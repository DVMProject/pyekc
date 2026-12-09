# Python EKC/DKF Key Container Library

A simple python library for reading and writing [KFDTool](https://github.com/omahacommsys/KFDtool) & [KFDEKC](https://github.com/DVMProject/kfdekc) crypto key containers, used for keyloading of commercial two-way radios.

## Installation

Simply download the `keycontainer.py` library file into your project's folder structure, or clone the entire repo. Either way, all functionality lives in a single file.

One external library is required: `cryptography`
```
pip install cryptography
```

## Usage

### Open a key container

```python
from .keycontainer import KeyContainer

# Open a container file using its password
container = KeyContainer.load_ekc("/path/to/container.ekc", "ContainerPassword")

# Or, open a container from raw bytes
container = KeyContainer.from_ekc_bytes(ekc_bytes, "ContainerPassword")

# Print out the keys in the container
for key in container.keys:
    print(f"KID {key.key_d}, Name {key.name}, AlgId: {key.algorithm_id}")
```

### Create and save a key container

```python
import random

from .keycontainer import AlgorithmId, KeyContainer, Key, Group, generate_key

# Create the keys
keys = [Key(id = i, name = f"Key {i}", key = generate_key(AlgorithmId.AES256))]

# Create the container
container = KeyContainer(
    keys = keys,
    groups = [Group(id = 1, name = "Default", keys = [k.id for k in keys])]
    next_key_number=len(keys) + 1,
    next_group_number=2,
    legacy=True
)

# Save it
container.save_ekc("/path/to/output.ekc", "ContainerPassword")
```