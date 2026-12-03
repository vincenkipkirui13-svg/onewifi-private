package com.onewifi.privateapp

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.wireguard.crypto.Key
import com.wireguard.crypto.KeyPair
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Creates a device-local WireGuard identity.
 *
 * The private WireGuard key is encrypted with an AES-256-GCM key held by
 * Android Keystore. Only the public key is intended to leave this device.
 * This class does not upload keys or configure a peer.
 */
class DeviceKeyStore(context: Context) {
    private val preferences = context.applicationContext
        .getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)

    @Synchronized
    fun getOrCreatePublicKey(): String {
        val encrypted = preferences.getString(ENCRYPTED_PRIVATE_KEY, null)
        val privateKey = if (encrypted == null) {
            val pair = KeyPair()
            val encodedPrivate = pair.privateKey.toBase64()
            persistPrivateKey(encodedPrivate)
            pair.publicKey.toBase64()
        } else {
            val restored = decryptPrivateKey(encrypted)
            KeyPair(Key.fromBase64(restored)).publicKey.toBase64()
        }
        return privateKey
    }

    private fun persistPrivateKey(privateKey: String) {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateAesKey())
        val ciphertext = cipher.doFinal(privateKey.toByteArray(Charsets.UTF_8))
        val payload = Base64.encodeToString(ciphertext, Base64.NO_WRAP)
        val iv = Base64.encodeToString(cipher.iv, Base64.NO_WRAP)
        check(preferences.edit()
            .putString(ENCRYPTED_PRIVATE_KEY, payload)
            .putString(IV, iv)
            .commit()) { "Could not securely save this device's WireGuard identity." }
    }

    private fun decryptPrivateKey(ciphertext: String): String {
        val ivText = preferences.getString(IV, null)
            ?: error("Stored WireGuard identity is incomplete.")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(
            Cipher.DECRYPT_MODE,
            getOrCreateAesKey(),
            GCMParameterSpec(GCM_TAG_BITS, Base64.decode(ivText, Base64.NO_WRAP))
        )
        val plaintext = cipher.doFinal(Base64.decode(ciphertext, Base64.NO_WRAP))
        return plaintext.toString(Charsets.UTF_8)
    }

    private fun getOrCreateAesKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (keyStore.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return generator.generateKey()
    }

    companion object {
        private const val PREFERENCES = "onewifi_device_identity"
        private const val ENCRYPTED_PRIVATE_KEY = "wireguard_private_key_ciphertext"
        private const val IV = "wireguard_private_key_iv"
        private const val KEY_ALIAS = "onewifi_wireguard_identity_aes"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
    }
}
