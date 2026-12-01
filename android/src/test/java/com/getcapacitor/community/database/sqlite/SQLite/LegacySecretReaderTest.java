package com.getcapacitor.community.database.sqlite.SQLite;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.BinaryKeysetWriter;
import com.google.crypto.tink.CleartextKeysetHandle;
import com.google.crypto.tink.DeterministicAead;
import com.google.crypto.tink.KeyTemplates;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.daead.DeterministicAeadConfig;
import com.google.crypto.tink.subtle.Base64;
import com.google.crypto.tink.subtle.Hex;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * Builds a SharedPreferences map exactly the way androidx.security EncryptedSharedPreferences
 * 1.1.0-alpha06 does (Tink 1.8 keysets, AES256_SIV names, AES256_GCM values, master-key
 * wrapped keysets), then reads it with LegacySecretReader, which uses no Tink.
 *
 * The Keystore master key is replaced by a software AES-GCM key producing the same
 * IV(12) || ciphertext || tag layout as Tink's AndroidKeystoreAesGcm.
 */
public class LegacySecretReaderTest {

    private static final String FILE_NAME = LegacySecretReader.PREFS_NAME;
    private static final String KEY_KEYSET = "__androidx_security_crypto_encrypted_prefs_key_keyset__";
    private static final String VALUE_KEYSET = "__androidx_security_crypto_encrypted_prefs_value_keyset__";
    private static final LegacySecretReader.Base64Decoder BASE64 = s -> java.util.Base64.getDecoder().decode(s);

    @BeforeClass
    public static void register() throws GeneralSecurityException {
        AeadConfig.register();
        DeterministicAeadConfig.register();
    }

    /** Software stand-in for the AndroidKeyStore master key, same wire layout. */
    private static final class SoftwareMasterKey implements Aead, LegacySecretReader.MasterKeyDecryptor {

        private final SecretKey key;

        SoftwareMasterKey() throws GeneralSecurityException {
            KeyGenerator generator = KeyGenerator.getInstance("AES");
            generator.init(256);
            key = generator.generateKey();
        }

        @Override
        public byte[] encrypt(byte[] plaintext, byte[] associatedData) throws GeneralSecurityException {
            byte[] iv = new byte[12];
            new SecureRandom().nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
            cipher.updateAAD(associatedData);
            byte[] ct = cipher.doFinal(plaintext);
            return ByteBuffer.allocate(iv.length + ct.length).put(iv).put(ct).array();
        }

        @Override
        public byte[] decrypt(byte[] ciphertext, byte[] associatedData) throws GeneralSecurityException {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, ciphertext, 0, 12));
            cipher.updateAAD(associatedData);
            return cipher.doFinal(ciphertext, 12, ciphertext.length - 12);
        }

        @Override
        public byte[] decrypt(byte[] ivCiphertextTag) throws GeneralSecurityException {
            return decrypt(ivCiphertextTag, new byte[0]);
        }
    }

    /** What EncryptedSharedPreferences leaves on disk. */
    private static final class LegacyFile {

        final Map<String, Object> entries = new HashMap<>();
        final DeterministicAead nameCipher;
        final Aead valueCipher;

        LegacyFile(SoftwareMasterKey master, String valueTemplate, boolean cleartextKeysets) throws Exception {
            KeysetHandle names = KeysetHandle.generateNew(KeyTemplates.get("AES256_SIV"));
            KeysetHandle values = KeysetHandle.generateNew(KeyTemplates.get(valueTemplate));
            entries.put(KEY_KEYSET, writeKeyset(names, master, cleartextKeysets));
            entries.put(VALUE_KEYSET, writeKeyset(values, master, cleartextKeysets));
            nameCipher = names.getPrimitive(DeterministicAead.class);
            valueCipher = values.getPrimitive(Aead.class);
        }

        @SuppressWarnings("deprecation")
        private static String writeKeyset(KeysetHandle handle, Aead master, boolean cleartext) throws Exception {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            if (cleartext) {
                CleartextKeysetHandle.write(handle, BinaryKeysetWriter.withOutputStream(out));
            } else {
                // AndroidKeysetManager -> KeysetHandle.write(writer, masterKey): EncryptedKeyset, empty AAD.
                handle.write(BinaryKeysetWriter.withOutputStream(out), master);
            }
            // SharedPrefKeysetWriter stores Hex.encode(proto bytes).
            return Hex.encode(out.toByteArray());
        }

        private String encryptName(String name) throws GeneralSecurityException {
            return Base64.encode(nameCipher.encryptDeterministically(name.getBytes(StandardCharsets.UTF_8), FILE_NAME.getBytes()));
        }

        void putString(String name, String value) throws GeneralSecurityException {
            byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
            ByteBuffer buffer = ByteBuffer.allocate(8 + bytes.length);
            buffer.putInt(0); // EncryptedType.STRING
            buffer.putInt(bytes.length);
            buffer.put(bytes);
            put(name, buffer.array());
        }

        void putInt(String name, int value) throws GeneralSecurityException {
            ByteBuffer buffer = ByteBuffer.allocate(8);
            buffer.putInt(2); // EncryptedType.INT
            buffer.putInt(value);
            put(name, buffer.array());
        }

        private void put(String name, byte[] plaintext) throws GeneralSecurityException {
            String encryptedName = encryptName(name);
            byte[] ct = valueCipher.encrypt(plaintext, encryptedName.getBytes(StandardCharsets.UTF_8));
            entries.put(encryptedName, Base64.encode(ct));
        }
    }

    @Test
    public void readsTheSqlitePluginSecret() throws Exception {
        SoftwareMasterKey master = new SoftwareMasterKey();
        LegacyFile file = new LegacyFile(master, "AES256_GCM", false);
        file.putString("secret", "8f2c1b9e-1d4a-4c2e-9f3b-0a7d5e6c4b21");

        List<String> strings = LegacySecretReader.readStrings(file.entries, master, BASE64);

        assertEquals(Collections.singletonList("8f2c1b9e-1d4a-4c2e-9f3b-0a7d5e6c4b21"), strings);
    }

    @Test
    public void skipsNonStringValuesAndKeepsEveryString() throws Exception {
        SoftwareMasterKey master = new SoftwareMasterKey();
        LegacyFile file = new LegacyFile(master, "AES256_GCM", false);
        file.putString("secret", "a'b\"c ünïcödé");
        file.putInt("counter", 7);

        List<String> strings = LegacySecretReader.readStrings(file.entries, master, BASE64);

        assertEquals(Collections.singletonList("a'b\"c ünïcödé"), strings);
    }

    @Test
    public void readsRawOutputPrefixKeysets() throws Exception {
        SoftwareMasterKey master = new SoftwareMasterKey();
        LegacyFile file = new LegacyFile(master, "AES256_GCM_RAW", false);
        file.putString("secret", "raw-prefix-secret");

        assertEquals(Collections.singletonList("raw-prefix-secret"), LegacySecretReader.readStrings(file.entries, master, BASE64));
    }

    @Test
    public void readsCleartextKeysetsTinkWritesWhenTheKeystoreWasUnusable() throws Exception {
        SoftwareMasterKey master = new SoftwareMasterKey();
        LegacyFile file = new LegacyFile(master, "AES256_GCM", true);
        file.putString("secret", "cleartext-keyset-secret");

        assertEquals(
            Collections.singletonList("cleartext-keyset-secret"),
            LegacySecretReader.readStrings(file.entries, new SoftwareMasterKey(), BASE64)
        );
    }

    @Test
    public void aWrongMasterKeyFailsInsteadOfReturningAWrongSecret() throws Exception {
        LegacyFile file = new LegacyFile(new SoftwareMasterKey(), "AES256_GCM", false);
        file.putString("secret", "s");

        try {
            LegacySecretReader.readStrings(file.entries, new SoftwareMasterKey(), BASE64);
            fail("expected the keyset decryption to fail");
        } catch (GeneralSecurityException expected) {
            // fall back to the app's copy of the key
        }
    }

    @Test
    public void aValueMovedToAnotherEntryDoesNotAuthenticate() throws Exception {
        SoftwareMasterKey master = new SoftwareMasterKey();
        LegacyFile file = new LegacyFile(master, "AES256_GCM", false);
        file.putString("secret", "s");
        String secretName = null;
        for (String name : file.entries.keySet()) {
            if (!name.startsWith("__androidx_security_crypto_encrypted_prefs_")) {
                secretName = name;
            }
        }
        Object value = file.entries.remove(secretName);
        file.entries.put(file.encryptName("other"), value);

        assertTrue(LegacySecretReader.readStrings(file.entries, master, BASE64).isEmpty());
    }

    @Test
    public void aMissingValueKeysetFails() {
        Map<String, Object> entries = new HashMap<>();
        entries.put(KEY_KEYSET, "00");
        try {
            LegacySecretReader.readStrings(entries, b -> b, BASE64);
            fail("expected a missing keyset to fail");
        } catch (GeneralSecurityException expected) {
            // fall back to the app's copy of the key
        }
    }
}
