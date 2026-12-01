package com.polduu.security;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

// Keys are generated per run, so none is committed
public final class TestKeys {

    private TestKeys() {
    }

    public static KeyPair generate(int bits) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(bits);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static Path writePrivateKey(KeyPair keyPair) {
        return writePem("PRIVATE KEY", keyPair.getPrivate().getEncoded());
    }

    public static Path writePublicKey(KeyPair keyPair) {
        return writePem("PUBLIC KEY", keyPair.getPublic().getEncoded());
    }

    private static Path writePem(String type, byte[] der) {
        try {
            Path file = Files.createTempFile("jwt-test", ".pem");
            file.toFile().deleteOnExit();
            String body = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der);
            return Files.writeString(file, "-----BEGIN " + type + "-----\n" + body + "\n-----END " + type + "-----\n");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
