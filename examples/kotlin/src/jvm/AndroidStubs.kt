// On a plain JVM there is no Android Keystore. An in-memory endpoint never calls this.
package dev.tendril

class KeystoreStateCipher {
  fun encrypt(plaintext: ByteArray, associatedData: ByteArray? = null): ByteArray =
    error("sealed state needs Android Keystore")

  fun decrypt(sealed: ByteArray, associatedData: ByteArray? = null): ByteArray =
    error("sealed state needs Android Keystore")
}
