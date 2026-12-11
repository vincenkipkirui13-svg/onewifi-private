package com.onewifi.privateapp

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Dedicated P-256 receipt-signing identity. It is separate from the
 * WireGuard X25519 key and is never exported as private key material.
 */
internal class InstallationSigningKeyStore(context: Context) {
    private val appContext = context.applicationContext

    @Synchronized
    fun publicKeyBase64Url(): String {
        val pair = loadOrCreateKeyPair()
        return Base64.encodeToString(
            pair.public.encoded,
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
        )
    }

    @Synchronized
    fun signReceipt(payload: String): String {
        require(payload.isNotBlank() && payload.length <= 4096) {
            "Installation receipt payload is invalid."
        }
        val privateKey = loadOrCreateKeyPair().private
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(privateKey)
        signer.update(payload.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(
            signer.sign(),
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
        )
    }

    private fun loadOrCreateKeyPair(): java.security.KeyPair {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = keyStore.getCertificate(KEY_ALIAS)
        if (existing != null) {
            val privateKey = keyStore.getKey(KEY_ALIAS, null) as? java.security.PrivateKey
                ?: error("Installation signing key is unavailable.")
            return java.security.KeyPair(existing.publicKey, privateKey)
        }

        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        generator.initialize(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec(CURVE))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(false)
                .build()
        )
        return generator.generateKeyPair()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "onewifi_gateway_installation_signing_p256"
        private const val CURVE = "secp256r1"
    }
}
