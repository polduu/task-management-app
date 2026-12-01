package com.polduu.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

// Reads RSA keys from PEM files, failing with a message that says what is wrong
final class RsaKeys {

    private static final int MIN_BITS = 2048;

    private RsaKeys() {
    }

    static RSAPrivateCrtKey readPrivateKey(Path path) {
        byte[] der = readPem(path, "PRIVATE KEY");
        try {
            if (KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der))
                    instanceof RSAPrivateCrtKey key) {
                requireMinimumSize(key.getModulus().bitLength(), path);
                return key;
            }
            throw new IllegalStateException("Cannot derive the public key from " + path);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Not a valid RSA private key: " + path, e);
        }
    }

    static RSAPublicKey readPublicKey(Path path) {
        byte[] der = readPem(path, "PUBLIC KEY");
        try {
            RSAPublicKey key = (RSAPublicKey) KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(der));
            requireMinimumSize(key.getModulus().bitLength(), path);
            return key;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Not a valid RSA public key: " + path, e);
        }
    }

    static RSAPublicKey publicKeyOf(RSAPrivateCrtKey privateKey) {
        try {
            return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(
                    new RSAPublicKeySpec(privateKey.getModulus(), privateKey.getPublicExponent()));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot derive the public key", e);
        }
    }

    private static byte[] readPem(Path path, String type) {
        String pem;
        try {
            pem = Files.readString(path).strip();
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read the key file: " + path, e);
        }
        String header = "-----BEGIN " + type + "-----";
        String footer = "-----END " + type + "-----";
        if (!pem.startsWith(header) || !pem.endsWith(footer)) {
            throw new IllegalStateException("Expected a PEM file with " + header + ": " + path);
        }
        try {
            return Base64.getMimeDecoder().decode(pem.substring(header.length(), pem.length() - footer.length()));
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("Malformed PEM file: " + path, e);
        }
    }

    private static void requireMinimumSize(int bits, Path path) {
        if (bits < MIN_BITS) {
            throw new IllegalStateException(
                    "RSA keys must have at least " + MIN_BITS + " bits, got " + bits + ": " + path);
        }
    }
}
