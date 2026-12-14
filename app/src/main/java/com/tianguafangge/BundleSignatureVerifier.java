/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.util.Base64;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;

/**
 * Verifies server-signed rule and feature bundles with an embedded public key.
 * The private signing key is never included in the Android APK.
 */
final class BundleSignatureVerifier {

    static final String ALGORITHM = "ECDSA-P256-SHA256";
    static final String KEY_ID = "5815a3c203e32fae";
    private static final byte[] CONTEXT =
        "scriptguard-bundle-v3\0".getBytes(StandardCharsets.US_ASCII);
    private static final String PUBLIC_KEY_BASE64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEom4ASXfuTHELA6IG"
            + "8vFZZlWvVPiphZirGPOmTDrn30sxbh6076HVKMfb83ml3L5M"
            + "jTxKqtYYt4Lo6FijxCh5VA==";

    private BundleSignatureVerifier() {}

    static byte[] verifyEnvelope(JSONObject envelope, String expectedPurpose)
        throws Exception {
        if (!ALGORITHM.equals(envelope.optString("algorithm", ""))) {
            throw new IllegalArgumentException("签名算法不受支持");
        }
        if (!KEY_ID.equals(envelope.optString("key_id", ""))) {
            throw new IllegalArgumentException("签名密钥 ID 不匹配");
        }
        if (!expectedPurpose.equals(envelope.optString("purpose", ""))) {
            throw new IllegalArgumentException("签名用途不匹配");
        }
        String expectedHash = envelope.optString("sha256", "").toLowerCase();
        String signatureText = envelope.optString("signature", "");
        byte[] payload = Base64.decode(
            envelope.optString("payload_base64", ""),
            Base64.NO_WRAP
        );
        if (payload.length == 0) {
            throw new IllegalArgumentException("签名载荷为空");
        }
        String actualHash = hex(
            MessageDigest.getInstance("SHA-256").digest(payload)
        );
        if (!constantTimeEquals(actualHash, expectedHash)) {
            throw new IllegalArgumentException("载荷 SHA-256 校验失败");
        }
        byte[] signature = Base64.decode(signatureText, Base64.NO_WRAP);
        if (signature.length == 0 || signature.length > 80) {
            throw new IllegalArgumentException("签名长度无效");
        }
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(publicKey());
        verifier.update(signedMessage(expectedPurpose, payload));
        if (!verifier.verify(signature)) {
            throw new IllegalArgumentException("ECDSA 签名校验失败");
        }
        return payload;
    }

    private static PublicKey publicKey() throws Exception {
        byte[] encoded = Base64.decode(PUBLIC_KEY_BASE64, Base64.NO_WRAP);
        return KeyFactory.getInstance("EC").generatePublic(
            new X509EncodedKeySpec(encoded)
        );
    }

    private static byte[] signedMessage(String purpose, byte[] payload) {
        byte[] purposeBytes = purpose.getBytes(StandardCharsets.US_ASCII);
        byte[] message = new byte[CONTEXT.length + purposeBytes.length + 1
            + payload.length];
        int offset = 0;
        System.arraycopy(CONTEXT, 0, message, offset, CONTEXT.length);
        offset += CONTEXT.length;
        System.arraycopy(purposeBytes, 0, message, offset, purposeBytes.length);
        offset += purposeBytes.length;
        message[offset++] = 0;
        System.arraycopy(payload, 0, message, offset, payload.length);
        return message;
    }

    private static String hex(byte[] bytes) {
        StringBuilder output = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            output.append(String.format("%02x", value & 0xff));
        }
        return output.toString();
    }

    private static boolean constantTimeEquals(String left, String right) {
        if (left == null || right == null) return false;
        return MessageDigest.isEqual(
            left.getBytes(StandardCharsets.US_ASCII),
            right.getBytes(StandardCharsets.US_ASCII)
        );
    }
}
