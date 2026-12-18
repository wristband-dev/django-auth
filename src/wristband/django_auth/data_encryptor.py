import base64
import json
from typing import Any, Dict, List, Optional, Union, cast

from cryptography.fernet import Fernet, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class DataEncryptor:
    """
    Provides encryption and decryption of data using Fernet symmetric encryption
    (AES-128-CBC with HMAC-SHA256).

    This class is designed to securely encrypt data dictionaries into strings suitable
    for storage in cookies and to decrypt those strings back into dictionaries.

    Supports key rotation by accepting multiple keys. The first key is used for
    encryption, while all keys are tried for decryption (allowing old sessions
    to remain valid during key rotation).

    The secret key(s) must be at least 32 characters to ensure sufficient entropy.
    Each Fernet key is derived from the whole secret with HKDF-SHA256.
    """

    _hkdf_salt = b"wristband-django-auth-v1"
    _hkdf_info = b"fernet-key"

    cipher: Union[Fernet, MultiFernet]

    def __init__(self, secret_key: Union[str, List[str]]) -> None:
        """
        Initialize the DataEncryptor with secret key(s).

        Args:
            secret_key: A secret string or list of strings, each at least 32 characters.
                       If a list, the first key encrypts, all keys can decrypt (key rotation).

        Raises:
            ValueError: If no secret_key is provided, if any key is less than 32 characters,
                       or if the list is empty.
        """
        # Handle single key or list of keys
        keys = [secret_key] if isinstance(secret_key, str) else secret_key

        if not keys:
            raise ValueError("Data Encryptor: secret_key is required")

        # Validate and convert all keys to Fernet format
        fernet_keys: List[Fernet] = []
        for i, key in enumerate(keys):
            if not key:
                raise ValueError(f"Data Encryptor: secret_key at index {i} cannot be empty")
            if len(key) < 32:
                raise ValueError(f"Data Encryptor: secret_key at index {i} must be at least 32 characters long")

            fernet_keys.append(Fernet(self._derive_fernet_key(key)))

        # Use MultiFernet if multiple keys, otherwise single Fernet
        if len(fernet_keys) > 1:
            self.cipher = MultiFernet(fernet_keys)
        else:
            self.cipher = fernet_keys[0]

    def _derive_fernet_key(self, secret: str) -> bytes:
        """
        Derives a Fernet key (base64 urlsafe-encoded 32 bytes) from the whole secret using HKDF-SHA256.
        """
        hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=self._hkdf_salt, info=self._hkdf_info)
        return base64.urlsafe_b64encode(hkdf.derive(secret.encode("utf-8")))

    def encrypt(self, data: Dict[str, Any]) -> str:
        """
        Encrypt a dictionary of data into a base64-encoded string.

        Uses the first key for encryption.

        Args:
            data (dict): The data dictionary to encrypt.

        Returns:
            str: The encrypted string representation suitable for use in cookies.

        Raises:
            TypeError: If the input data is not a dictionary.
        """
        if not isinstance(data, dict):
            raise TypeError("Data must be a dictionary")

        json_data: bytes = json.dumps(data).encode()
        encrypted: bytes = self.cipher.encrypt(json_data)
        return encrypted.decode()

    def decrypt(self, encrypted_str: str, ttl: Optional[int] = None) -> Dict[str, Any]:
        """
        Decrypt an encrypted string back into a dictionary.

        Tries all configured keys for decryption (supports key rotation).

        Args:
            encrypted_str (str): The encrypted string to decrypt.
            ttl (int, optional): The max age of the encrypted string in seconds. When provided, decryption fails
                for strings encrypted longer ago than this.

        Returns:
            dict: The decrypted data dictionary.

        Raises:
            ValueError: If the input string is empty.
            cryptography.fernet.InvalidToken: If decryption fails with all keys.
            json.JSONDecodeError: If decrypted data is not valid JSON.
        """
        if not encrypted_str:
            raise ValueError("Empty encrypted string cannot be decrypted")

        decrypted_bytes: bytes = self.cipher.decrypt(encrypted_str.encode(), ttl=ttl)
        return cast(Dict[str, Any], json.loads(decrypted_bytes.decode()))
