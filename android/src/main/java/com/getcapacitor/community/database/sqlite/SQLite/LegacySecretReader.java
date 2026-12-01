package com.getcapacitor.community.database.sqlite.SQLite;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Reads the string values written by androidx.security EncryptedSharedPreferences
 * (security-crypto 1.1.0-alpha06 on Tink 1.8), using only javax.crypto, so the passphrase
 * stored by upstream @capacitor-community/sqlite 8.1.1 can be carried over without shipping
 * security-crypto or Tink.
 *
 * Format, as EncryptedSharedPreferences writes it into its SharedPreferences file:
 *  - "__androidx_security_crypto_encrypted_prefs_value_keyset__" = hex(EncryptedKeyset proto).
 *    EncryptedKeyset.encrypted_keyset (field 2) = master-key AES-GCM of the Keyset proto with
 *    empty associated data: IV(12) || ciphertext || tag(16). The master key is the
 *    AndroidKeyStore key "_androidx_security_master_key_". Tink falls back to a cleartext
 *    Keyset when the Keystore was unusable, so that form is accepted too.
 *  - Keyset.key[].key_data.value = AesGcmKey proto; AesGcmKey.key_value (field 3) is the key.
 *  - Each entry: name = Base64(AES-SIV(name)), value = Base64(Tink AES-GCM ciphertext) with
 *    associated data = the UTF-8 bytes of that stored name. Ciphertext = output prefix
 *    (0x01 + big-endian key id for TINK, none for RAW) || IV(12) || ciphertext || tag(16).
 *  - Plaintext = int type (STRING = 0) || int length || UTF-8 bytes, big-endian.
 *
 * Entry names are never decrypted (that needs AES-SIV, which javax.crypto lacks). Every value
 * is decrypted instead; GCM authentication makes a wrong key or a tampered value fail, never
 * yield a wrong string. The caller decides which candidate is the passphrase.
 *
 * The core is pure Java so it can be unit-tested against Tink-written data on the JVM; the
 * Android-specific parts (Keystore master key, Base64) are passed in.
 */
public final class LegacySecretReader {

    public static final String PREFS_NAME = "sqlite_encrypted_shared_prefs";
    public static final String MASTER_KEY_ALIAS = "_androidx_security_master_key_";

    static final String KEYSET_PREFIX = "__androidx_security_crypto_encrypted_prefs_";
    static final String VALUE_KEYSET = "__androidx_security_crypto_encrypted_prefs_value_keyset__";

    private static final String AES_GCM_TYPE_URL = "type.googleapis.com/google.crypto.tink.AesGcmKey";
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int TINK_PREFIX_BYTES = 5;
    private static final byte TINK_START_BYTE = 0x01;
    private static final int OUTPUT_PREFIX_RAW = 3;
    private static final int TYPE_STRING = 0;

    /** Decrypts the keyset with the master key: IV(12) || ciphertext || tag, empty AAD. */
    public interface MasterKeyDecryptor {
        byte[] decrypt(byte[] ivCiphertextTag) throws GeneralSecurityException;
    }

    public interface Base64Decoder {
        byte[] decode(String value);
    }

    private LegacySecretReader() {}

    /** One AES-GCM key from the value keyset. */
    static final class ValueKey {

        final int keyId;
        final boolean raw;
        final byte[] key;

        ValueKey(int keyId, boolean raw, byte[] key) {
            this.keyId = keyId;
            this.raw = raw;
            this.key = key;
        }
    }

    /**
     * Every string value in the file that decrypts and authenticates. Entries of other types
     * and entries that fail authentication are skipped.
     *
     * @param entries the raw SharedPreferences map (getAll()) of {@link #PREFS_NAME}
     * @throws GeneralSecurityException when the value keyset is missing or cannot be opened
     */
    public static List<String> readStrings(Map<String, ?> entries, MasterKeyDecryptor master, Base64Decoder base64)
        throws GeneralSecurityException {
        Object keysetHex = entries.get(VALUE_KEYSET);
        if (!(keysetHex instanceof String)) {
            throw new GeneralSecurityException("value keyset missing");
        }
        List<ValueKey> keys = loadValueKeys(hexDecode((String) keysetHex), master);
        if (keys.isEmpty()) {
            throw new GeneralSecurityException("value keyset holds no AES-GCM key");
        }

        List<String> strings = new ArrayList<>();
        for (Map.Entry<String, ?> entry : entries.entrySet()) {
            String name = entry.getKey();
            if (name == null || name.startsWith(KEYSET_PREFIX) || !(entry.getValue() instanceof String)) {
                continue;
            }
            byte[] ciphertext;
            try {
                ciphertext = base64.decode((String) entry.getValue());
            } catch (IllegalArgumentException e) {
                continue;
            }
            byte[] plaintext = decryptValue(keys, ciphertext, name.getBytes(StandardCharsets.UTF_8));
            String value = plaintext == null ? null : decodeString(plaintext);
            if (plaintext != null) {
                Arrays.fill(plaintext, (byte) 0);
            }
            if (value != null) {
                strings.add(value);
            }
        }
        return strings;
    }

    // ------------------------------------------------------------- keyset

    static List<ValueKey> loadValueKeys(byte[] stored, MasterKeyDecryptor master) throws GeneralSecurityException {
        GeneralSecurityException encryptedFailure = null;
        // Normal form: EncryptedKeyset { bytes encrypted_keyset = 2; ... }.
        try {
            byte[] encrypted = firstBytesField(stored, 2);
            if (encrypted != null) {
                byte[] keyset = master.decrypt(encrypted);
                List<ValueKey> keys = parseKeyset(keyset);
                Arrays.fill(keyset, (byte) 0);
                if (!keys.isEmpty()) {
                    return keys;
                }
            }
        } catch (GeneralSecurityException e) {
            encryptedFailure = e;
        } catch (RuntimeException e) {
            encryptedFailure = new GeneralSecurityException("encrypted keyset unreadable", e);
        }
        // Fallback form: a cleartext Keyset, written by Tink when the Keystore was unusable.
        try {
            List<ValueKey> keys = parseKeyset(stored);
            if (!keys.isEmpty()) {
                return keys;
            }
        } catch (RuntimeException ignored) {
            // not a cleartext keyset either
        }
        if (encryptedFailure != null) {
            throw encryptedFailure;
        }
        return new ArrayList<>();
    }

    /** Keyset { uint32 primary_key_id = 1; repeated Key key = 2; } */
    static List<ValueKey> parseKeyset(byte[] keyset) {
        List<ValueKey> keys = new ArrayList<>();
        ProtoReader r = new ProtoReader(keyset);
        while (r.hasMore()) {
            int tag = r.readTag();
            if (fieldNumber(tag) == 2 && wireType(tag) == 2) {
                ValueKey key = parseKey(r.readBytes());
                if (key != null) {
                    keys.add(key);
                }
            } else {
                r.skip(wireType(tag));
            }
        }
        return keys;
    }

    /** Key { KeyData key_data = 1; KeyStatusType status = 2; uint32 key_id = 3; OutputPrefixType output_prefix_type = 4; } */
    private static ValueKey parseKey(byte[] key) {
        byte[] keyData = null;
        int keyId = 0;
        int prefixType = 0;
        ProtoReader r = new ProtoReader(key);
        while (r.hasMore()) {
            int tag = r.readTag();
            int field = fieldNumber(tag);
            if (field == 1 && wireType(tag) == 2) {
                keyData = r.readBytes();
            } else if (field == 3 && wireType(tag) == 0) {
                keyId = (int) r.readVarint();
            } else if (field == 4 && wireType(tag) == 0) {
                prefixType = (int) r.readVarint();
            } else {
                r.skip(wireType(tag));
            }
        }
        if (keyData == null) {
            return null;
        }
        // KeyData { string type_url = 1; bytes value = 2; KeyMaterialType key_material_type = 3; }
        String typeUrl = null;
        byte[] value = null;
        r = new ProtoReader(keyData);
        while (r.hasMore()) {
            int tag = r.readTag();
            int field = fieldNumber(tag);
            if (field == 1 && wireType(tag) == 2) {
                typeUrl = new String(r.readBytes(), StandardCharsets.UTF_8);
            } else if (field == 2 && wireType(tag) == 2) {
                value = r.readBytes();
            } else {
                r.skip(wireType(tag));
            }
        }
        if (!AES_GCM_TYPE_URL.equals(typeUrl) || value == null) {
            return null;
        }
        // AesGcmKey { uint32 version = 1; AesGcmParams params = 2; bytes key_value = 3; }
        byte[] aesKey = null;
        r = new ProtoReader(value);
        while (r.hasMore()) {
            int tag = r.readTag();
            if (fieldNumber(tag) == 3 && wireType(tag) == 2) {
                aesKey = r.readBytes();
            } else {
                r.skip(wireType(tag));
            }
        }
        if (aesKey == null || (aesKey.length != 16 && aesKey.length != 32)) {
            return null;
        }
        return new ValueKey(keyId, prefixType == OUTPUT_PREFIX_RAW, aesKey);
    }

    // ------------------------------------------------------------- values

    private static byte[] decryptValue(List<ValueKey> keys, byte[] ciphertext, byte[] associatedData) {
        for (ValueKey key : keys) {
            int offset;
            if (key.raw) {
                offset = 0;
            } else {
                if (ciphertext.length < TINK_PREFIX_BYTES || ciphertext[0] != TINK_START_BYTE) {
                    continue;
                }
                int id = ByteBuffer.wrap(ciphertext, 1, 4).getInt();
                if (id != key.keyId) {
                    continue;
                }
                offset = TINK_PREFIX_BYTES;
            }
            if (ciphertext.length < offset + GCM_IV_BYTES + GCM_TAG_BITS / 8) {
                continue;
            }
            try {
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(key.key, "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, ciphertext, offset, GCM_IV_BYTES)
                );
                cipher.updateAAD(associatedData);
                return cipher.doFinal(ciphertext, offset + GCM_IV_BYTES, ciphertext.length - offset - GCM_IV_BYTES);
            } catch (GeneralSecurityException e) {
                // wrong key or tampered value: try the next key
            }
        }
        return null;
    }

    /** int type || int length || UTF-8 bytes; null for any other type or a malformed buffer. */
    static String decodeString(byte[] plaintext) {
        if (plaintext.length < 8) {
            return null;
        }
        ByteBuffer buffer = ByteBuffer.wrap(plaintext);
        if (buffer.getInt() != TYPE_STRING) {
            return null;
        }
        int length = buffer.getInt();
        if (length < 0 || length != buffer.remaining()) {
            return null;
        }
        byte[] bytes = new byte[length];
        buffer.get(bytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------- helpers

    static byte[] hexDecode(String hex) throws GeneralSecurityException {
        if (hex.length() % 2 != 0) {
            throw new GeneralSecurityException("odd-length hex keyset");
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new GeneralSecurityException("non-hex keyset");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static byte[] firstBytesField(byte[] message, int field) {
        ProtoReader r = new ProtoReader(message);
        while (r.hasMore()) {
            int tag = r.readTag();
            if (fieldNumber(tag) == field && wireType(tag) == 2) {
                return r.readBytes();
            }
            r.skip(wireType(tag));
        }
        return null;
    }

    private static int fieldNumber(int tag) {
        return tag >>> 3;
    }

    private static int wireType(int tag) {
        return tag & 7;
    }

    /** Minimal protobuf wire-format reader: varint, 64-bit, length-delimited, 32-bit. */
    private static final class ProtoReader {

        private final byte[] buf;
        private int pos;

        ProtoReader(byte[] buf) {
            this.buf = buf;
        }

        boolean hasMore() {
            return pos < buf.length;
        }

        int readTag() {
            return (int) readVarint();
        }

        long readVarint() {
            long result = 0;
            for (int shift = 0; shift < 64; shift += 7) {
                if (pos >= buf.length) {
                    throw new IllegalArgumentException("truncated varint");
                }
                byte b = buf[pos++];
                result |= (long) (b & 0x7f) << shift;
                if ((b & 0x80) == 0) {
                    return result;
                }
            }
            throw new IllegalArgumentException("malformed varint");
        }

        byte[] readBytes() {
            long length = readVarint();
            if (length < 0 || length > buf.length - pos) {
                throw new IllegalArgumentException("truncated field");
            }
            byte[] out = Arrays.copyOfRange(buf, pos, pos + (int) length);
            pos += (int) length;
            return out;
        }

        void skip(int wireType) {
            switch (wireType) {
                case 0:
                    readVarint();
                    break;
                case 1:
                    advance(8);
                    break;
                case 2:
                    readBytes();
                    break;
                case 5:
                    advance(4);
                    break;
                default:
                    throw new IllegalArgumentException("unsupported wire type " + wireType);
            }
        }

        private void advance(int n) {
            if (n > buf.length - pos) {
                throw new IllegalArgumentException("truncated field");
            }
            pos += n;
        }
    }
}
