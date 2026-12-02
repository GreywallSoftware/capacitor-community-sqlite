package com.getcapacitor.community.database.sqlite.SQLite;

import static com.getcapacitor.community.database.sqlite.SQLite.UtilsSQLCipher.State.DOES_NOT_EXIST;
import static com.getcapacitor.community.database.sqlite.SQLite.UtilsSQLCipher.State.ENCRYPTED_GLOBAL_SECRET;
import static com.getcapacitor.community.database.sqlite.SQLite.UtilsSQLCipher.State.ENCRYPTED_SECRET;
import static com.getcapacitor.community.database.sqlite.SQLite.UtilsSQLCipher.State.UNKNOWN;

import android.content.Context;
import android.content.SharedPreferences;
import android.text.TextUtils;
import java.io.File;
import java.security.SecureRandom;

public class UtilsSecret {

    private static final String TAG = UtilsFile.class.getName();
    private UtilsFile uFile = new UtilsFile();
    private GlobalSQLite globVar = new GlobalSQLite();
    private UtilsSQLCipher uCipher = new UtilsSQLCipher();

    /** Entry names in the secret store. "secret" is upstream's and must not change. */
    public static final String SECRET_KEY = "secret";
    public static final String PENDING_SECRET_KEY = "pending_secret";
    public static final String SECRET_VERSION_KEY = "secret_version";

    /** No secret stored. */
    public static final int VERSION_NONE = 0;
    /** A caller-supplied passphrase (setEncryptionSecret / changeEncryptionSecret). */
    public static final int VERSION_SEEDED = 1;
    /** A random secret generated natively (generateEncryptionSecret / rotateEncryptionSecret). */
    public static final int VERSION_RANDOM = 2;

    private static final int RANDOM_SECRET_BYTES = 32;
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private static SharedPreferences sharedPreferences;
    private Context context;

    public UtilsSecret(Context context, SharedPreferences sharedPreferences) {
        this.context = context;
        this.sharedPreferences = sharedPreferences;
    }

    /**
     * SetEncryptionSecret
     * @param passphrase
     * @throws Exception
     */
    public void setEncryptionSecret(String passphrase) throws Exception {
        setEncryptionSecret(passphrase, VERSION_SEEDED);
    }

    /**
     * SetEncryptionSecret, recording how the secret was made.
     * @param passphrase
     * @param version VERSION_SEEDED or VERSION_RANDOM
     * @throws Exception
     */
    public void setEncryptionSecret(String passphrase, int version) throws Exception {
        try {
            if (TextUtils.isEmpty(passphrase)) {
                String msg = "passphrase must not be empty";
                throw new Exception(msg);
            }
            // test if Encryption secret is already set
            String savedPassPhrase = getPassphrase();
            if (savedPassPhrase != null && savedPassPhrase.length() > 0) {
                throw new Exception("a passphrase has already been set ");
            }
            // Store encrypted passphrase in sharedPreferences
            storePassphrase(passphrase, version);

            // Get the list of databases
            String[] dbList = uFile.getListOfFiles(context);
            if (dbList.length > 0) {
                for (String dbName : dbList) {
                    File file = context.getDatabasePath(dbName);

                    UtilsSQLCipher.State state = uCipher.getDatabaseState(context, file, sharedPreferences, globVar);
                    // change password if encrypted with globVar.secret
                    if (state == ENCRYPTED_GLOBAL_SECRET) {
                        uCipher.changePassword(context, file, globVar.secret, passphrase);
                    } else if (state == DOES_NOT_EXIST || state == UNKNOWN) {
                        String msg = "State for: " + dbName + " not correct";
                        throw new Exception(msg);
                    }
                }
            }
        } catch (Exception e) {
            throw new Exception(e.getMessage());
        }
    }

    /**
     * ChangeEncryptionSecret
     * @param passphrase
     * @param oldPassphrase
     * @throws Exception
     */
    public void changeEncryptionSecret(String passphrase, String oldPassphrase) throws Exception {
        try {
            if (TextUtils.isEmpty(passphrase) || TextUtils.isEmpty(oldPassphrase)) {
                String msg = "Passphrase and/or oldpassphrase must not be empty";
                throw new Exception(msg);
            }
            // check the oldPassphrase
            String secret = getPassphrase();
            if (secret == null || secret.length() == 0) {
                String msg = "Encryption secret has not been set";
                throw new Exception(msg);
            } else if (!secret.equals(oldPassphrase)) {
                String msg = "Oldpassphrase is wrong secret";
                throw new Exception(msg);
            } else {
                // Get the list of databases
                String[] dbList = uFile.getListOfFiles(context);
                if (dbList.length > 0) {
                    for (String dbName : dbList) {
                        File file = context.getDatabasePath(dbName);

                        UtilsSQLCipher.State state = uCipher.getDatabaseState(context, file, sharedPreferences, globVar);
                        // change password if encrypted with oldPassphrase
                        if (state == ENCRYPTED_SECRET) {
                            uCipher.changePassword(context, file, oldPassphrase, passphrase);
                        } else if (state == DOES_NOT_EXIST || state == ENCRYPTED_GLOBAL_SECRET || state == UNKNOWN) {
                            String msg = "State for: " + dbName + " not correct";
                            throw new Exception(msg);
                        }
                    }
                }
                // Store the new encrypted passphrase in sharedPreferences
                storePassphrase(passphrase, VERSION_SEEDED);
            }
        } catch (Exception e) {
            throw new Exception(e.getMessage());
        }
    }

    /**
     * ClearEncryptionSecret
     * @throws Exception
     */
    public void clearEncryptionSecret() throws Exception {
        try {
            // Clear without decrypting: an unreadable secret must still be removable,
            // or the unrecoverable state could never be reset.
            if (hasStoredPassphrase() || sharedPreferences.contains(PENDING_SECRET_KEY)) {
                clearPassphrase();
            }
        } catch (Exception e) {
            throw new Exception(e.getMessage());
        }
    }

    /**
     * CheckEncryptionSecret
     * @param passphrase
     * @throws Exception
     */
    public Boolean checkEncryptionSecret(String passphrase) throws Exception {
        Boolean ret = false;
        try {
            if (TextUtils.isEmpty(passphrase)) {
                String msg = "passphrase must not be empty";
                throw new Exception(msg);
            }
            // test if Encryption secret is already set
            String savedPassPhrase = getPassphrase();
            if (savedPassPhrase.isEmpty()) {
                throw new Exception("no passphrase stored  in sharedPreferences");
            }

            if (savedPassPhrase.equals(passphrase)) {
                ret = true;
            }
            return ret;
        } catch (Exception e) {
            throw new Exception(e.getMessage());
        }
    }

    public void setPassphrase(String passphrase) {
        storePassphrase(passphrase, VERSION_SEEDED);
    }

    /**
     * Writes the secret and its version in one synchronous commit. commit, not apply:
     * a rekey must never run against a secret that is not yet on disk.
     */
    public void storePassphrase(String passphrase, int version) {
        boolean ok = sharedPreferences.edit().putString(SECRET_KEY, passphrase).putInt(SECRET_VERSION_KEY, version).commit();
        if (!ok) {
            throw new IllegalStateException("failed to persist the encryption secret");
        }
    }

    /** VERSION_NONE when no secret is stored; a secret stored before versions existed is VERSION_SEEDED. */
    public static int getSecretVersion() {
        if (!sharedPreferences.contains(SECRET_KEY)) {
            return VERSION_NONE;
        }
        return sharedPreferences.getInt(SECRET_VERSION_KEY, VERSION_SEEDED);
    }

    /** True when a secret is stored, even if it cannot be decrypted. */
    public static boolean hasStoredPassphrase() {
        return sharedPreferences.contains(SECRET_KEY);
    }

    public String getPendingPassphrase() {
        return sharedPreferences.getString(PENDING_SECRET_KEY, "");
    }

    public void setPendingPassphrase(String passphrase) {
        boolean ok = sharedPreferences.edit().putString(PENDING_SECRET_KEY, passphrase).commit();
        if (!ok) {
            throw new IllegalStateException("failed to persist the pending encryption secret");
        }
    }

    public void clearPendingPassphrase() {
        sharedPreferences.edit().remove(PENDING_SECRET_KEY).commit();
    }

    /**
     * Makes the pending secret current: one commit writes the new secret and version and drops
     * pending, so a crash leaves either the old state (recoverable) or the new one.
     */
    public void promotePendingPassphrase() {
        String pending = getPendingPassphrase();
        if (pending.isEmpty()) {
            throw new IllegalStateException("no pending encryption secret to promote");
        }
        boolean ok = sharedPreferences
            .edit()
            .putString(SECRET_KEY, pending)
            .putInt(SECRET_VERSION_KEY, VERSION_RANDOM)
            .remove(PENDING_SECRET_KEY)
            .commit();
        if (!ok) {
            throw new IllegalStateException("failed to promote the pending encryption secret");
        }
    }

    /** 32 random bytes as 64 lowercase hex characters (never contains a quote). */
    public static String generateHexSecret() {
        byte[] bytes = new byte[RANDOM_SECRET_BYTES];
        new SecureRandom().nextBytes(bytes);
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xff;
            out[i * 2] = HEX[v >>> 4];
            out[i * 2 + 1] = HEX[v & 0x0f];
        }
        java.util.Arrays.fill(bytes, (byte) 0);
        return new String(out);
    }

    public static String getPassphrase() {
        String passphrase = sharedPreferences.getString(SECRET_KEY, "");
        return passphrase;
    }

    public void clearPassphrase() {
        sharedPreferences.edit().remove(SECRET_KEY).remove(PENDING_SECRET_KEY).remove(SECRET_VERSION_KEY).commit();
    }

    public static Boolean isPassphrase() {
        if (!getPassphrase().isEmpty()) {
            return true;
        }
        return false;
    }
}
