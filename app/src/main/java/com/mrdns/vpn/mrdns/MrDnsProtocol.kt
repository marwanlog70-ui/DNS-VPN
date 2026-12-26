package com.mrdns.vpn.mrdns

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Wire format for MR DNS Tunnel. Mirrors exactly between the Kotlin client (this file) and the
 * Python server (mr_dns_server.py) -- both MUST stay in sync if this is changed.
 *
 * Upstream (device -> VPS), carried in the QUERY NAME (hostname-safe characters only):
 *   <type-char>.<base32(frameHeader+ciphertext)-split-into-63-byte-labels...>.<sid>.t.<domain>
 *   (the type char is always its own label so it never eats into the 63-byte label budget)
 *
 * Downstream (VPS -> device), carried in the TXT ANSWER (raw bytes, no base32 needed):
 *   frameHeader + ciphertext
 *
 * frameHeader (8 bytes, prepended before AES-GCM-encrypting the rest of the frame):
 *   [0]   seq high byte
 *   [1]   seq low byte
 *   [2]   fragment index      (0-based)
 *   [3]   fragment total      (1-based count of fragments for this seq)
 *   [4]   flags (bit0 = MORE_PENDING: server has more queued data after this fragment)
 *   [5]   reserved
 *   [6-7] reserved
 */
object MrDnsProtocol {
    const val TYPE_HELLO = 'h'      // client -> server: start session / auth
    const val TYPE_HELLO_ACK = 'H'  // server -> client (via TXT): session id + server nonce
    const val TYPE_DATA = 'd'       // client -> server: upstream IP packet fragment
    const val TYPE_POLL = 'p'       // client -> server: "do you have anything for me?"
    const val TYPE_KEEPALIVE = 'k'  // client -> server: keep session alive while idle

    const val FLAG_MORE_PENDING = 0x01
    const val HEADER_LEN = 8
    const val MAX_LABEL_LEN = 63
    // Leaves headroom for "<type><b32>.{sid=8}.t.{domain}" under the 253-byte DNS name limit.
    const val MAX_QUERY_PAYLOAD_BYTES = 110

    private val B32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567".toCharArray()
    private val B32_LOOKUP = IntArray(128) { -1 }.also { map ->
        B32_ALPHABET.forEachIndexed { i, c -> map[c.code] = i }
    }

    /** RFC4648 base32, lowercase, no padding -- every character is hostname-label-safe. */
    fun base32Encode(data: ByteArray): String {
        if (data.isEmpty()) return ""
        val sb = StringBuilder((data.size * 8 + 4) / 5)
        var buffer = 0
        var bitsLeft = 0
        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bitsLeft += 8
            while (bitsLeft >= 5) {
                bitsLeft -= 5
                sb.append(B32_ALPHABET[(buffer shr bitsLeft) and 0x1F])
            }
        }
        if (bitsLeft > 0) {
            sb.append(B32_ALPHABET[(buffer shl (5 - bitsLeft)) and 0x1F])
        }
        return sb.toString()
    }

    fun base32Decode(text: String): ByteArray {
        val out = ArrayList<Byte>(text.length * 5 / 8 + 1)
        var buffer = 0
        var bitsLeft = 0
        for (c in text) {
            val v = if (c.code < 128) B32_LOOKUP[c.code] else -1
            if (v < 0) continue // ignore separators/dots stripped by caller, be lenient
            buffer = (buffer shl 5) or v
            bitsLeft += 5
            if (bitsLeft >= 8) {
                bitsLeft -= 8
                out.add(((buffer shr bitsLeft) and 0xFF).toByte())
            }
        }
        return out.toByteArray()
    }

    /** Splits a base32 string into dot-joined DNS labels, each within MAX_LABEL_LEN. */
    fun chunkIntoLabels(b32: String): String =
        b32.chunked(MAX_LABEL_LEN).joinToString(".")

    fun buildHeader(seq: Int, fragIndex: Int, fragTotal: Int, morePending: Boolean): ByteArray {
        val h = ByteArray(HEADER_LEN)
        h[0] = ((seq shr 8) and 0xFF).toByte()
        h[1] = (seq and 0xFF).toByte()
        h[2] = fragIndex.toByte()
        h[3] = fragTotal.toByte()
        h[4] = if (morePending) FLAG_MORE_PENDING.toByte() else 0
        return h
    }

    data class ParsedHeader(val seq: Int, val fragIndex: Int, val fragTotal: Int, val morePending: Boolean)

    fun parseHeader(data: ByteArray): ParsedHeader {
        require(data.size >= HEADER_LEN) { "frame shorter than header" }
        val seq = ((data[0].toInt() and 0xFF) shl 8) or (data[1].toInt() and 0xFF)
        val fragIndex = data[2].toInt() and 0xFF
        val fragTotal = data[3].toInt() and 0xFF
        val more = (data[4].toInt() and FLAG_MORE_PENDING) != 0
        return ParsedHeader(seq, fragIndex, fragTotal, more)
    }

    // ---- Crypto: secret (shared passphrase) + client/server nonce -> AES-256-GCM session key ----

    fun sha256(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        parts.forEach { md.update(it) }
        return md.digest()
    }

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    fun randomBytes(n: Int): ByteArray {
        val b = ByteArray(n)
        SecureRandom().nextBytes(b)
        return b
    }

    /** Derives the session key from the shared secret + both nonces. Same on client and server. */
    fun deriveSessionKey(secret: String, clientNonce: ByteArray, serverNonce: ByteArray): ByteArray =
        sha256(secret.toByteArray(Charsets.UTF_8), clientNonce, serverNonce)

    /** HELLO auth tag proves knowledge of the secret without sending it: HMAC(secret, clientNonce). */
    fun helloAuthTag(secret: String, clientNonce: ByteArray): ByteArray =
        hmacSha256(secret.toByteArray(Charsets.UTF_8), clientNonce)

    fun aesGcmEncrypt(key: ByteArray, iv: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        return cipher.doFinal(plaintext)
    }

    fun aesGcmDecrypt(key: ByteArray, iv: ByteArray, ciphertext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        return cipher.doFinal(ciphertext)
    }

    /** 12-byte GCM IV derived from the sequence number + fragment index so it never repeats per session. */
    fun ivFor(sessionSalt: ByteArray, seq: Int, fragIndex: Int): ByteArray {
        val h = sha256(sessionSalt, byteArrayOf(
            (seq shr 8).toByte(), seq.toByte(), fragIndex.toByte()
        ))
        return h.copyOf(12)
    }
}
