"""
Utility functions for generic_apis app.
"""
import logging
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
import base64

# Set up logger
logger = logging.getLogger(__name__)

def decrypt_string(encrypted_string, key, iv):
    """
    Decrypts a string using AES decryption.
    
    Args:
        encrypted_string: Base64 encoded encrypted string
        key: Encryption key (must be 32 bytes for AES-256)
        iv: Initialization vector (must be 16 bytes)
    
    Returns:
        Decrypted string
    """
    try:
        # Decode base64
        encrypted_bytes = base64.b64decode(encrypted_string)
        
        # Create cipher
        backend = default_backend()
        cipher = Cipher(
            algorithms.AES(key.encode('utf-8')),
            modes.CBC(iv.encode('utf-8')),
            backend=backend
        )
        decryptor = cipher.decryptor()
        
        # Decrypt
        decrypted_bytes = decryptor.update(encrypted_bytes) + decryptor.finalize()
        
        # Remove padding
        unpadder = padding.PKCS7(128).unpadder()
        decrypted_bytes = unpadder.update(decrypted_bytes) + unpadder.finalize()
        
        decrypted_string = decrypted_bytes.decode('utf-8')
        
        return decrypted_string
    except Exception as e:
        logger.error(f"Decryption failed: {str(e)}")
        raise

def log_request(status_code):
    """
    Logs the HTTP status code of a request.
    
    Args:
        status_code: HTTP status code to log
    """
    logger.info(f"Request processed with status code: {status_code}")

