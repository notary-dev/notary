from abc import ABC, abstractmethod

from asn1crypto import x509


class Signer(ABC):
    @abstractmethod
    def get_certificate(self) -> x509.Certificate:
        """Returns the signer's X.509 certificate."""
        raise NotImplementedError

    @abstractmethod
    def sign_hash(self, digest: bytes) -> bytes:
        """Signs a 32-byte SHA-256 digest and returns an RSA signature."""
        raise NotImplementedError
