// On a plain JVM there is no Android Keystore. State is stored as it is: for tests only.
package dev.tendril

class KeystoreStateCipher {
  fun encrypt(plaintext: ByteArray, associatedData: ByteArray? = null): ByteArray =
    plaintext.copyOf()

  fun decrypt(sealed: ByteArray, associatedData: ByteArray? = null): ByteArray = sealed.copyOf()
}
