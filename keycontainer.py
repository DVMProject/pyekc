"""
SPDX-License-Identifier: MIT

PyEKC Key Container File Library
MIT Open Source. Use is subject to license terms.
DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.

Read and write the EKC and DKF key containers used by DVMProject/kfdekc
and the legacy omahacommsys/KFDtool.

Requires Python 3.9+ and `pip install cryptography`.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import os
import struct
import warnings
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from enum import IntEnum

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

__all__ = ["KeyContainer", "Key", "RsiKey", "Group", "AlgorithmId", "ContainerError",
           "KeyValidationError", "fix_des_parity", "has_valid_des_parity", "generate_key"]

_XENC = "http://www.w3.org/2001/04/xmlenc#"
_DKF_ALGS = {0x81: "Des", 0x84: "Aes"}

class ContainerError(Exception):
    """Wrong password, or a corrupt or unsupported container."""

class KeyValidationError(ValueError):
    """A key has an unknown algorithm ID, the wrong length or bad DES parity."""

class AlgorithmId(IntEnum):
    """
    P25 algorithm IDs, as listed in TIA-102.BAAC-D 2.8
    """
    ACCORDION = 0x00    # Type 1
    BATON_ODD = 0x01    # Type 1
    FIREFLY = 0x02      # Type 1
    MAYFLY = 0x03       # Type 1
    SAVILLE = 0x04      # Type 1
    PADSTONE = 0x05     # Type 1
    BATON_EVEN = 0x41   # Type 1
    CLEAR = 0x80        # reserved for clear operation, cannot carry a key
    DESOFB = 0x81
    TDES = 0x83
    AES256 = 0x84
    AES128 = 0x85
    DESXL = 0x9F
    DVIXL = 0xA0
    DVPXL = 0xA1
    ADP = 0xAA          # RC4-based, 40-bit key

    @property
    def key_length(self) -> int | None:
        """Required key length in bytes, or None if this library doesn't check it."""
        return _KEY_LENGTHS.get(self)

# DES algorithm IDs
_DES_ALGS = (AlgorithmId.DESOFB, AlgorithmId.DESXL)

# Lengths required for each algorithm
_KEY_LENGTHS = {
    AlgorithmId.DESOFB: 8, AlgorithmId.DESXL: 8,
    AlgorithmId.AES256: 32, AlgorithmId.AES128: 16,
    AlgorithmId.ADP: 5,
}

def has_valid_des_parity(key: bytes) -> bool:
    """
    True if every byte has odd parity (the low bit is the parity bit)
    """
    return all((b).bit_count() % 2 == 1 for b in key)

def fix_des_parity(key: bytes) -> bytes:
    """
    Return the key with the low bit of every byte set to give odd parity
    """
    return bytes(b if (b).bit_count() % 2 == 1 else b ^ 1 for b in key)

def generate_key(algorithm_id: AlgorithmId | int) -> bytes:
    """
    Random key of the right length (with correct parity for DES)
    """
    alg = AlgorithmId(algorithm_id)
    if alg.key_length is None:
        raise KeyValidationError(f"no key length is known for {alg.name}")
    key = os.urandom(alg.key_length)
    return fix_des_parity(key) if alg in _DES_ALGS else key

def _check_key(alg: AlgorithmId, key: bytes) -> None:
    if alg is AlgorithmId.CLEAR:
        raise KeyValidationError("algorithm ID 0x80 is reserved for clear operation")
    want = alg.key_length
    if want is not None and len(key) != want:
        raise KeyValidationError(f"{alg.name} needs a {want}-byte key, got {len(key)} bytes")
    if alg in _DES_ALGS and not has_valid_des_parity(key):
        raise KeyValidationError(f"{alg.name} key does not have odd parity (see fix_des_parity)")


@dataclass
class Key:
    id: int = 0                 # container-local ID, referenced by groups
    name: str = ""
    active_keyset: bool = True  # if True, keyset_id is ignored at keyload
    keyset_id: int = 1
    sln: int = 1
    key_type_auto: bool = True
    key_type_tek: bool = False
    key_type_kek: bool = False
    key_id: int = 1
    algorithm_id: AlgorithmId = AlgorithmId.AES256
    key: bytes = field(default=b"", repr=False)  # repr=False: keep out of logs

    def __setattr(self, name, value):
        """
        Perform type checking for certain values
        """
        if name == "algorithm_id":
            try:
                value = AlgorithmId(value)
            except ValueError:
                shown = f"0x{value:02X}" if isinstance(value, int) else repr(value)
                raise KeyValidationError(f"unknown algorithm ID {shown}") from None
        elif name == "key":
            if not isinstance(value, (bytes, bytearray, memoryview)):
                raise KeyValidationError("key must be bytes")
            value = bytes(value)
        super().__setattr__(name, value)

    def __post_init__(self):
        """
        Validate the key data against the selected algorithm on init
        """
        self.validate()

    def validate(self) -> None:
        """
        Raise KeyValidationError if the key doesn't suit its algorithm
        """
        try:
            _check_key(self.algorithm_id, self.key)
        except KeyValidationError as e:
            raise KeyValidationError(f"key {self.name!r} (key ID {self.key_id}): {e}") from None


@dataclass
class RsiKey(Key):
    """A UKEK or LLA entry."""
    rsi_id: int = 0


@dataclass
class Group:
    id: int = 0
    name: str = ""
    keys: list[int] = field(default_factory=list)  # Key.id values


# (dataclass attribute, XML element, type), in the order the C# serializer uses
_KEY_FIELDS = [
    ("id", "Id", int), ("name", "Name", str),
    ("active_keyset", "ActiveKeyset", bool), ("keyset_id", "KeysetId", int),
    ("sln", "Sln", int), ("key_type_auto", "KeyTypeAuto", bool),
    ("key_type_tek", "KeyTypeTek", bool), ("key_type_kek", "KeyTypeKek", bool),
    ("key_id", "KeyId", int), ("algorithm_id", "AlgorithmId", int),
    ("key", "Key", bytes),
]
_RSI_FIELDS = _KEY_FIELDS + [("rsi_id", "RsiId", int)]


@dataclass
class KeyContainer:
    keys: list[Key] = field(default_factory=list)
    groups: list[Group] = field(default_factory=list)
    ukeks: list[RsiKey] = field(default_factory=list)
    llas: list[RsiKey] = field(default_factory=list)
    next_key_number: int = 1
    next_group_number: int = 1
    next_ukek_number: int = 1
    next_lla_number: int = 1
    legacy: bool = False  # True = EKC inner version 1.0 (set by load_ekc)

    def validate(self) -> None:
        """Check every key in the container. Raises KeyValidationError."""
        for item in (*self.keys, *self.ukeks, *self.llas):
            item.validate()

    def add_key(self, **attrs) -> Key:
        """Add a traffic key, assigning its container ID. A valid key is required"""
        attrs.setdefault("name", f"Key {self.next_key_number}")
        item = Key(id=self.next_key_number, **attrs)
        self.next_key_number += 1
        self.keys.append(item)
        return item

    # ---- EKC -----------------------------------------------------------

    @classmethod
    def load_ekc(cls, path: str, password: str) -> KeyContainer:
        """
        Load an EKC file from a path

        Args:
            path (str): the path to the EKC file to load
            password (str): the password for decrypting the container

        Returns:
            KeyContainer: the loaded and decrypted key container
        """
        with open(path, "rb") as f:
            return cls.from_ekc_bytes(f.read(), password)

    @classmethod
    def from_ekc_bytes(cls, data: bytes, password: str) -> KeyContainer:
        """
        Decodes an EKC file's bytes and decode into a KeyContainer object

        Args:
            data (bytes): the EKC bytes to decode
            password (str): the EKC decode password

        Raises:
            ContainerError: if the decode or decryption fails

        Returns:
            KeyContainer: the decoded KeyContainer
        """
        data = memoryview(data).tobytes()  # also accepts bytearray, memoryview
        try:
            xml = gzip.decompress(data[4:])
            if len(xml) != struct.unpack_from("<I", data)[0]:
                raise ContainerError("length prefix mismatch")
            outer = ET.fromstring(xml)
            if outer.tag != "OuterContainer" or not outer.get("version", "").startswith("1."):
                raise ContainerError("not a version 1 EKC")
            kd = outer.find("KeyDerivation")
            if (kd.findtext("DerivationAlgorithm"), kd.findtext("HashAlgorithm")) != ("PBKDF2", "SHA512"):
                raise ContainerError("unsupported key derivation")
            key = hashlib.pbkdf2_hmac(
                "sha512", password.encode(),
                base64.b64decode(kd.findtext("Salt")),
                int(kd.findtext("IterationCount")), int(kd.findtext("KeyLength")))
            blob = base64.b64decode(outer.findtext(f".//{{{_XENC}}}CipherValue"))
            inner = ET.fromstring(_decrypt(key, blob[:16], blob[16:], xmlenc=True))
            return cls._from_inner(inner)
        except ContainerError:
            raise
        except KeyValidationError as e:
            raise ContainerError(f"container holds an invalid key: {e}") from e
        except Exception as e:
            raise ContainerError("cannot read EKC (wrong password or corrupt file)") from e

    def save_ekc(self, path: str, password: str, *, legacy: bool | None = None,
                 drop_rsi_keys: bool = False) -> None:
        """
        Save an EKC file to a given path.

        This function will raise the same exceptions as to_ekc_bytes

        Args:
            path (str): the path to save the EKC file to
            password (str): the password to encrypt the EKC with
            legacy (bool | None, optional): Whether to use the legacy V1 EKC format. Defaults to None which will preserve the loaded format.
            drop_rsi_keys (bool, optional): Whether to drop LLA/UKEK keys when saving. Defaults to False.
        """
        # Build first, so that a failure does not truncate an existing file.
        data = self.to_ekc_bytes(password, legacy=legacy, drop_rsi_keys=drop_rsi_keys)
        with open(path, "wb") as f:
            f.write(data)

    def to_ekc_bytes(self, password: str, *, legacy: bool | None = None,
                     drop_rsi_keys: bool = False) -> bytes:
        """
        Encode and encrypt an EKC file to raw bytes

        Args:
            password (str): the password to encrypt the EKC with
            legacy (bool | None, optional): Whether to use the legacy V1 EKC format. Defaults to None which will preserve the loaded format.
            drop_rsi_keys (bool, optional): Whether to drop LLA/UKEK keys when saving. Defaults to False.

        Raises:
            ContainerError: if LLA/UKEK keys are present and legacy = True, unless drop_rsi_keys is also True

        Returns:
            bytes: the encoded and encrypted EKC container bytes
        """
        legacy = self.legacy if legacy is None else legacy
        if legacy and (self.ukeks or self.llas) and not drop_rsi_keys:
            raise ContainerError(
                f"legacy EKC cannot store {len(self.ukeks)} UKEK(s) and {len(self.llas)} "
                "LLA(s); pass legacy=False, or drop_rsi_keys=True to omit them")
        self.validate()
        salt, iv = os.urandom(32), os.urandom(16)
        key = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, 100_000, 32)

        outer = ET.Element("OuterContainer", version="1.0")
        kd = ET.SubElement(outer, "KeyDerivation")
        for tag, value in (("DerivationAlgorithm", "PBKDF2"), ("HashAlgorithm", "SHA512"),
                           ("Salt", _b64(salt)), ("IterationCount", "100000"),
                           ("KeyLength", "32")):
            ET.SubElement(kd, tag).text = value

        enc = ET.SubElement(outer, "EncryptedData", Type=_XENC + "Element", xmlns=_XENC)
        ET.SubElement(enc, "EncryptionMethod", Algorithm=_XENC + "aes256-cbc")
        cipher_data = ET.SubElement(enc, "CipherData")
        plaintext = ET.tostring(self._to_inner(legacy), encoding="utf-8")
        ET.SubElement(cipher_data, "CipherValue").text = _b64(iv + _encrypt(key, iv, plaintext))

        xml = _document(outer)
        return struct.pack("<I", len(xml)) + gzip.compress(xml)

    def _to_inner(self, legacy: bool) -> ET.Element:
        root = ET.Element("InnerContainer", version="1.0" if legacy else "2.0")

        def add_keys(tag, item_tag, items, spec):
            parent = ET.SubElement(root, tag)
            for item in items:
                node = ET.SubElement(parent, item_tag)
                for attr, xml_name, kind in spec:
                    value = getattr(item, attr)
                    if kind is bool:
                        text = "true" if value else "false"
                    elif kind is bytes:
                        text = value.hex().upper()
                    else:
                        text = str(int(value)) if kind is int else str(value)
                    ET.SubElement(node, xml_name).text = text

        def add_counter(tag, value):
            ET.SubElement(root, tag).text = str(value)

        add_keys("Keys", "KeyItem", self.keys, _KEY_FIELDS)
        add_counter("NextKeyNumber", self.next_key_number)
        groups = ET.SubElement(root, "Groups")
        for group in self.groups:
            node = ET.SubElement(groups, "GroupItem")
            ET.SubElement(node, "Id").text = str(group.id)
            ET.SubElement(node, "Name").text = group.name
            members = ET.SubElement(node, "Keys")
            for key_id in group.keys:
                ET.SubElement(members, "int").text = str(key_id)
        add_counter("NextGroupNumber", self.next_group_number)
        if legacy:
            return root
        add_keys("UKEKs", "RSIKeyItem", self.ukeks, _RSI_FIELDS)
        add_counter("NextUKEKNumber", self.next_ukek_number)
        add_keys("LLAs", "RSIKeyItem", self.llas, _RSI_FIELDS)
        add_counter("NextLLANumber", self.next_lla_number)
        return root

    @classmethod
    def _from_inner(cls, root: ET.Element) -> KeyContainer:
        major = int(root.get("version", "").split(".")[0])
        if root.tag != "InnerContainer" or major not in (1, 2):
            raise ContainerError("unsupported inner container")

        def read_keys(path, item_cls, spec):
            items = []
            for node in root.findall(path):
                attrs = {}
                for attr, xml_name, kind in spec:
                    text = node.findtext(xml_name)
                    if text is None:
                        continue  # keep the dataclass default
                    if kind is bool:
                        attrs[attr] = text in ("true", "1")
                    elif kind is bytes:
                        attrs[attr] = bytes.fromhex(text)
                    else:
                        attrs[attr] = kind(text)
                items.append(item_cls(**attrs))
            return items

        return cls(
            legacy=major == 1,
            keys=read_keys("Keys/KeyItem", Key, _KEY_FIELDS),
            groups=[Group(int(g.findtext("Id")), g.findtext("Name", ""),
                          [int(i.text) for i in g.findall("Keys/int")])
                    for g in root.findall("Groups/GroupItem")],
            ukeks=read_keys("UKEKs/RSIKeyItem", RsiKey, _RSI_FIELDS),
            llas=read_keys("LLAs/RSIKeyItem", RsiKey, _RSI_FIELDS),
            next_key_number=int(root.findtext("NextKeyNumber", "1")),
            next_group_number=int(root.findtext("NextGroupNumber", "1")),
            next_ukek_number=int(root.findtext("NextUKEKNumber", "1")),
            next_lla_number=int(root.findtext("NextLLANumber", "1")),
        )

    # ---- DKF -----------------------------------------------------------

    @classmethod
    def load_dkf(cls, path, password: str) -> KeyContainer:
        """Load a DKF file. See from_dkf_bytes."""
        with open(path, "rb") as f:
            return cls.from_dkf_bytes(f.read(), password)

    @classmethod
    def from_dkf_bytes(cls, data: bytes, password: str) -> KeyContainer:
        """Parse traffic keys from a kfdekc-style DKF held in memory.

        DKF has no key names, groups, UKEKs or LLAs. Names are generated.
        """
        data = memoryview(data).tobytes()
        try:
            params = {p.get("id"): p.get("value")
                      for p in ET.fromstring(data).findall("paramdata/param")}
            if params["encryptMode"] != "Aes256Cbc" or params["rfc2898"].lower() != "true":
                raise ContainerError("unsupported DKF encryption")
            key = hashlib.pbkdf2_hmac(
                "sha1", password.encode(), base64.b64decode(params["salt"]),
                int(params["iterations"]), 32)
            plain = _decrypt(key, base64.b64decode(params["iv"]),
                             base64.b64decode(params["content"]))
            inner = ET.fromstring(gzip.decompress(plain))

            container = cls()
            alg_ids = {name: number for number, name in _DKF_ALGS.items()}
            for node in inner.findall("valuedata/key"):
                if node.get("ekalg", "Unencrypted") != "Unencrypted":
                    raise ContainerError("wrapped (encrypted) key values are not supported")
                kek = node.get("keytype", "Tek").lower() == "kek"
                container.add_key(
                    active_keyset=False,
                    keyset_id=int(node.get("ksid", "1")),
                    sln=int(node.get("sln")),
                    key_type_auto=False, key_type_tek=not kek, key_type_kek=kek,
                    key_id=int(node.get("id")),
                    algorithm_id=alg_ids[node.get("alg")],
                    key=bytes.fromhex(node.get("value")),
                )
            return container
        except ContainerError:
            raise
        except KeyValidationError as e:
            raise ContainerError(f"container holds an invalid key: {e}") from e
        except Exception as e:
            raise ContainerError("cannot read DKF (wrong password or corrupt file)") from e

    def save_dkf(self, path, password: str) -> list[Key]:
        """Write a DKF file and return the keys that were left out."""
        data, skipped = self._build_dkf(password)
        _warn_skipped(skipped)
        with open(path, "wb") as f:
            f.write(data)
        return skipped

    def to_dkf_bytes(self, password: str) -> tuple[bytes, list[Key]]:
        """Export traffic keys to DKF. Returns (data, keys that were left out).

        As in kfdekc, only DES-OFB (0x81) and AES-256 (0x84) keys that are not
        marked KEK are written. UKEKs, LLAs, groups and names are never written.
        """
        data, skipped = self._build_dkf(password)
        _warn_skipped(skipped)
        return data, skipped

    def _build_dkf(self, password: str) -> tuple[bytes, list[Key]]:
        self.validate()
        inner = ET.Element("personality", definition="1", device="1",
                           name="KFDtool EKC to DKF", family="KeyManager")
        values = ET.SubElement(inner, "valuedata")

        params = [
            ("enablefips", "boolean", "false"), ("pin", "string", ""),
            ("kek", "string", ""), ("prevkek", "string", ""),
            ("desmac", "string", ""), ("prevdesmac", "string", ""),
            ("version", "integer", "5"), ("kekencryptionalg", "string", ""),
            ("desmacencryptionalg", "string", ""),
            ("tekencryptionalg", "string", "Unencrypted"),
            ("aesfipskek", "string", ""), ("prevaesfipskek", "string", ""),
            ("fipsmackey", "string", ""), ("prevfipsmackey", "string", ""),
            ("aesfipskekencryptionalg", "string", ""),
            ("fipsmackeyencryptionalg", "string", ""),
            ("pinisvalidflag", "boolean", "false"), ("ismaster", "boolean", "true"),
        ]
        for ref, (name, kind, value) in enumerate(params):
            ET.SubElement(values, "param", ref=f"{ref:012d}", id=name, type=kind, value=value)

        skipped = []
        for k in self.keys:
            if k.key_type_kek or k.algorithm_id not in _DKF_ALGS:
                skipped.append(k)
                continue
            ET.SubElement(values, "key", {
                "alg": _DKF_ALGS[k.algorithm_id], "plat": "P25", "id": str(k.key_id),
                "ksid": str(k.keyset_id), "ksname": f"Set{k.keyset_id:03d}",
                "sln": str(k.sln), "ekid": "0", "ekalg": "Unencrypted",
                "keytype": "Tek", "value": k.key.hex().upper(), "interop": "False"})

        salt, iv = os.urandom(32), os.urandom(16)
        key = hashlib.pbkdf2_hmac("sha1", password.encode(), salt, 10_000, 32)
        content = _encrypt(key, iv, gzip.compress(_document(inner)))

        outer = ET.Element("personality", pdlversion="2", defaultversion="1",
                           valueversion="1", devicetype="KeyManager",
                           targetversionmajor="0", targetversionminor="0",
                           type="User", percategory="Encrypted")
        paramdata = ET.SubElement(outer, "paramdata")
        for name, kind, value in (
                ("encryptMode", "string", "Aes256Cbc"), ("rfc2898", "boolean", "True"),
                ("iv", "string", _b64(iv)), ("salt", "string", _b64(salt)),
                ("iterations", "int32", "10000"), ("content", "string", _b64(content))):
            ET.SubElement(paramdata, "param", id=name, type=kind, value=value)

        return _document(outer), skipped


# ---- helpers -----------------------------------------------------------

def _warn_skipped(skipped: list) -> None:
    if skipped:
        warnings.warn(f"{len(skipped)} key(s) not representable in DKF were skipped",
                      stacklevel=3)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _document(root: ET.Element) -> bytes:
    return b'<?xml version="1.0" encoding="UTF-8"?>' + ET.tostring(root, encoding="utf-8")


def _encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padder.update(data) + padder.finalize()) + encryptor.finalize()


def _decrypt(key: bytes, iv: bytes, data: bytes, xmlenc: bool = False) -> bytes:
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    plain = decryptor.update(data) + decryptor.finalize()
    if xmlenc:
        # XML Encryption padding (what .NET writes in an EKC): the filler bytes
        # are random and only the last byte, the pad length, is meaningful.
        if not 1 <= plain[-1] <= 16:
            raise ValueError("invalid padding")
        return plain[:-plain[-1]]
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(plain) + unpadder.finalize()