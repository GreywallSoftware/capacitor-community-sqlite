package com.getcapacitor.community.database.sqlite.SQLite;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.UserNotAuthenticatedException;
import android.util.Base64;
import android.util.Log;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.ProviderException;
import java.security.UnrecoverableKeyException;
import java.util.Map;
import java.util.Set;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Keystore-backed replacement for androidx.security EncryptedSharedPreferences.
 *
 * String values are encrypted with AES-256-GCM under a non-exportable AndroidKeyStore key
 * (StrongBox when the device has it, otherwise the TEE) and written to a plain
 * SharedPreferences file as "v1:" + Base64(IV || ciphertext || tag). The entry name is bound
 * as associated data, so a value cannot be moved to another entry. Entry names, ints, longs
 * and booleans are metadata and are stored as-is.
 *
 * It implements SharedPreferences so UtilsSecret, UtilsSQLCipher and Database keep working
 * unchanged. Only what the plugin uses is supported: getString / contains / int, long and
 * boolean getters, and an Editor with putString / putInt / putLong / putBoolean / remove /
 * clear / commit / apply. getAll and string sets throw, so a stored secret never leaks through
 * a generic dump.
 *
 * Failure modes are distinct on purpose:
 * - {@link SecretUnreadableException}: a value is stored but can never be decrypted
 *   (key deleted or permanently invalidated, ciphertext corrupt). Callers treat this as
 *   unrecoverable. It is never reported as "no secret", so nothing derives a replacement.
 * - {@link KeystoreUnavailableException}: the Keystore failed for a reason that may pass
 *   (user not authenticated in biometric mode, a transient provider error). Retry later.
 */
public class KeystoreSecretStore implements SharedPreferences {

    private static final String TAG = KeystoreSecretStore.class.getName();

    public static final String PREFS_NAME = "sqlite_keystore_secret_prefs";
    public static final String KEY_ALIAS = "capacitor_sqlite_secret_key";

    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String FORMAT_PREFIX = "v1:";
    private static final int GCM_TAG_BITS = 128;
    private static final int GCM_IV_BYTES = 12;
    private static final int KEY_BITS = 256;

    /** A value is stored but can never be decrypted. */
    public static class SecretUnreadableException extends IllegalStateException {

        public SecretUnreadableException(String message, Throwable cause) {
            super("SECRET_UNREADABLE: " + message, cause);
        }
    }

    /** The Keystore could not be used right now; the value may be readable later. */
    public static class KeystoreUnavailableException extends IllegalStateException {

        public KeystoreUnavailableException(String message, Throwable cause) {
            super("KEYSTORE_UNAVAILABLE: " + message, cause);
        }
    }

    private final Context context;
    private final SharedPreferences prefs;
    private final boolean userAuthenticationRequired;
    private final int authenticationValiditySeconds;

    public KeystoreSecretStore(Context context, boolean userAuthenticationRequired, int authenticationValiditySeconds) {
        this.context = context.getApplicationContext();
        this.prefs = this.context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        this.userAuthenticationRequired = userAuthenticationRequired;
        this.authenticationValiditySeconds = authenticationValiditySeconds;
    }

    // ---------------------------------------------------------------- reads

    @Override
    public String getString(String key, String defValue) {
        String stored = prefs.getString(key, null);
        if (stored == null) {
            return defValue;
        }
        return decrypt(key, stored);
    }

    @Override
    public boolean contains(String key) {
        return prefs.contains(key);
    }

    @Override
    public int getInt(String key, int defValue) {
        return prefs.getInt(key, defValue);
    }

    @Override
    public long getLong(String key, long defValue) {
        return prefs.getLong(key, defValue);
    }

    @Override
    public boolean getBoolean(String key, boolean defValue) {
        return prefs.getBoolean(key, defValue);
    }

    @Override
    public float getFloat(String key, float defValue) {
        return prefs.getFloat(key, defValue);
    }

    @Override
    public Map<String, ?> getAll() {
        throw new UnsupportedOperationException("KeystoreSecretStore does not expose getAll");
    }

    @Override
    public Set<String> getStringSet(String key, Set<String> defValues) {
        throw new UnsupportedOperationException("KeystoreSecretStore does not support string sets");
    }

    @Override
    public void registerOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener listener) {
        prefs.registerOnSharedPreferenceChangeListener(listener);
    }

    @Override
    public void unregisterOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener listener) {
        prefs.unregisterOnSharedPreferenceChangeListener(listener);
    }

    // --------------------------------------------------------------- writes

    @Override
    public Editor edit() {
        return new KeystoreEditor(prefs.edit());
    }

    private class KeystoreEditor implements Editor {

        private final Editor inner;

        KeystoreEditor(Editor inner) {
            this.inner = inner;
        }

        @Override
        public Editor putString(String key, String value) {
            if (value == null) {
                inner.remove(key);
            } else {
                inner.putString(key, encrypt(key, value));
            }
            return this;
        }

        @Override
        public Editor putInt(String key, int value) {
            inner.putInt(key, value);
            return this;
        }

        @Override
        public Editor putLong(String key, long value) {
            inner.putLong(key, value);
            return this;
        }

        @Override
        public Editor putBoolean(String key, boolean value) {
            inner.putBoolean(key, value);
            return this;
        }

        @Override
        public Editor putFloat(String key, float value) {
            inner.putFloat(key, value);
            return this;
        }

        @Override
        public Editor putStringSet(String key, Set<String> values) {
            throw new UnsupportedOperationException("KeystoreSecretStore does not support string sets");
        }

        @Override
        public Editor remove(String key) {
            inner.remove(key);
            return this;
        }

        @Override
        public Editor clear() {
            inner.clear();
            return this;
        }

        @Override
        public boolean commit() {
            return inner.commit();
        }

        @Override
        public void apply() {
            inner.apply();
        }
    }

    // --------------------------------------------------------------- crypto

    private String encrypt(String entry, String plaintext) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            // No IV is passed: the Keystore generates a fresh random one per encryption
            // (randomized encryption is required on the key), so an IV is never reused.
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey());
            cipher.updateAAD(entry.getBytes(StandardCharsets.UTF_8));
            byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            byte[] iv = cipher.getIV();
            if (iv == null || iv.length != GCM_IV_BYTES) {
                throw new GeneralSecurityException("unexpected GCM IV length");
            }
            byte[] out = ByteBuffer.allocate(iv.length + ciphertext.length).put(iv).put(ciphertext).array();
            return FORMAT_PREFIX + Base64.encodeToString(out, Base64.NO_WRAP);
        } catch (UserNotAuthenticatedException e) {
            throw new KeystoreUnavailableException("user not authenticated", e);
        } catch (GeneralSecurityException | ProviderException e) {
            throw new KeystoreUnavailableException("encrypt failed: " + e.getClass().getSimpleName(), e);
        }
    }

    private String decrypt(String entry, String stored) {
        if (!stored.startsWith(FORMAT_PREFIX)) {
            throw new SecretUnreadableException("unknown value format for " + entry, null);
        }
        byte[] blob;
        try {
            blob = Base64.decode(stored.substring(FORMAT_PREFIX.length()), Base64.NO_WRAP);
        } catch (IllegalArgumentException e) {
            throw new SecretUnreadableException("corrupt value for " + entry, e);
        }
        if (blob.length <= GCM_IV_BYTES) {
            throw new SecretUnreadableException("truncated value for " + entry, null);
        }
        SecretKey key = loadKey();
        if (key == null) {
            // A value exists but its key does not: the key was deleted, or the file was
            // restored onto another device. It can never be decrypted.
            throw new SecretUnreadableException("key missing for " + entry, null);
        }
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, blob, 0, GCM_IV_BYTES));
            cipher.updateAAD(entry.getBytes(StandardCharsets.UTF_8));
            byte[] plaintext = cipher.doFinal(blob, GCM_IV_BYTES, blob.length - GCM_IV_BYTES);
            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (UserNotAuthenticatedException e) {
            throw new KeystoreUnavailableException("user not authenticated", e);
        } catch (AEADBadTagException | KeyPermanentlyInvalidatedException e) {
            throw new SecretUnreadableException("value cannot be decrypted for " + entry, e);
        } catch (GeneralSecurityException | ProviderException e) {
            throw new KeystoreUnavailableException("decrypt failed: " + e.getClass().getSimpleName(), e);
        }
    }

    private SecretKey loadKey() {
        try {
            KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
            keyStore.load(null);
            if (!keyStore.containsAlias(KEY_ALIAS)) {
                return null;
            }
            return (SecretKey) keyStore.getKey(KEY_ALIAS, null);
        } catch (UnrecoverableKeyException e) {
            throw new SecretUnreadableException("key unrecoverable", e);
        } catch (Exception e) {
            throw new KeystoreUnavailableException("keystore load failed: " + e.getClass().getSimpleName(), e);
        }
    }

    private synchronized SecretKey getOrCreateKey() throws GeneralSecurityException {
        SecretKey existing = loadKey();
        if (existing != null) {
            return existing;
        }
        SecretKey created;
        if (hasStrongBox()) {
            try {
                created = generateKey(true);
            } catch (ProviderException e) {
                // StrongBoxUnavailableException is a ProviderException, as are vendor StrongBox failures.
                Log.w(TAG, "StrongBox key generation failed, falling back to TEE: " + e.getClass().getSimpleName());
                created = generateKey(false);
            }
        } else {
            created = generateKey(false);
        }
        logSecurityLevel(created);
        return created;
    }

    private boolean hasStrongBox() {
        return (
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.getPackageManager().hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        );
    }

    private SecretKey generateKey(boolean strongBox) throws GeneralSecurityException {
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(KEY_BITS)
            .setRandomizedEncryptionRequired(true);
        if (userAuthenticationRequired) {
            builder.setUserAuthenticationRequired(true);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    authenticationValiditySeconds,
                    KeyProperties.AUTH_BIOMETRIC_STRONG | KeyProperties.AUTH_DEVICE_CREDENTIAL
                );
            } else {
                builder.setUserAuthenticationValidityDurationSeconds(authenticationValiditySeconds);
            }
        }
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true);
        }
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
        generator.init(builder.build());
        return generator.generateKey();
    }

    /** Evidence for SC-28 reviews: where the key lives. Never logs key material. */
    @SuppressWarnings("deprecation")
    private void logSecurityLevel(SecretKey key) {
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(key.getAlgorithm(), ANDROID_KEYSTORE);
            KeyInfo info = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
            String level;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                switch (info.getSecurityLevel()) {
                    case KeyProperties.SECURITY_LEVEL_STRONGBOX:
                        level = "STRONGBOX";
                        break;
                    case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT:
                        level = "TRUSTED_ENVIRONMENT";
                        break;
                    case KeyProperties.SECURITY_LEVEL_SOFTWARE:
                        level = "SOFTWARE";
                        break;
                    default:
                        level = "UNKNOWN(" + info.getSecurityLevel() + ")";
                }
            } else {
                level = info.isInsideSecureHardware() ? "SECURE_HARDWARE" : "SOFTWARE";
            }
            Log.i(TAG, "sqlite secret key created, security level " + level);
        } catch (Exception e) {
            Log.w(TAG, "could not read key security level: " + e.getClass().getSimpleName());
        }
    }
}
