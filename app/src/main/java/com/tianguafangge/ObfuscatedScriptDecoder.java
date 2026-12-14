/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

/**
 * Decodes the nested shell wrapper used by several uploaded sample scripts.
 *
 * The wrapper stores a gzip stream after an integer byte offset. Every byte is
 * XORed with a hex key which is itself stored as octal printf escapes. The
 * decoded stream can contain another wrapper, so decoding is repeated until a
 * plain shell script is reached. Nothing from the script is executed here.
 */
final class ObfuscatedScriptDecoder {

    static final int MAX_DECODED_BYTES = 16 * 1024 * 1024;
    private static final int MAX_HEADER_BYTES = 256 * 1024;
    private static final int MAX_LAYERS = 8;

    private static final Pattern OFFSET_ASSIGNMENT = Pattern.compile(
        "(?m)^\\s*(_[A-Za-z0-9]+)='(0{8,})([0-9]+)'\\s*$"
    );
    private static final Pattern PRINTF_HEX_ASSIGNMENT = Pattern.compile(
        "(_[A-Za-z0-9]+)=\\$\\(printf\\s+'((?:\\\\[0-7]{3})+)'"
    );
    private static final Pattern AWK_KEY_VARIABLE = Pattern.compile(
        "-v\\s+_[A-Za-z0-9]+=\"\\$(_[A-Za-z0-9]+)\""
    );
    private static final Pattern OCTAL_ESCAPE = Pattern.compile("\\\\([0-7]{3})");
    private static final Pattern HEX_KEY = Pattern.compile("(?i)[0-9a-f]{16,128}");

    private ObfuscatedScriptDecoder() {}

    static final class DecodeResult {
        final byte[] data;
        final int layers;
        final List<String> details;
        final boolean truncated;

        DecodeResult(
            byte[] data,
            int layers,
            List<String> details,
            boolean truncated
        ) {
            this.data = data;
            this.layers = layers;
            this.details = Collections.unmodifiableList(
                new ArrayList<String>(details)
            );
            this.truncated = truncated;
        }
    }

    static DecodeResult decode(byte[] source) {
        List<String> details = new ArrayList<String>();
        byte[] current = source == null ? new byte[0] : source;
        int layers = 0;
        boolean truncated = false;
        for (int depth = 0; depth < MAX_LAYERS; depth++) {
            int headerLength = Math.min(current.length, MAX_HEADER_BYTES);
            String header = new String(
                current,
                0,
                headerLength,
                StandardCharsets.ISO_8859_1
            );
            if (!looksLikeWrapper(header)) break;
            Wrapper wrapper = parseWrapper(header, current.length);
            if (wrapper == null) {
                details.add("发现疑似嵌套包装，但关键参数不完整，禁止执行。");
                truncated = true;
                break;
            }
            byte[] unpacked;
            try {
                unpacked = unpackLayer(current, wrapper);
            } catch (Exception error) {
                details.add("第 " + (layers + 1) + " 层解码失败：" + safeMessage(error));
                truncated = true;
                break;
            }
            if (unpacked == null) {
                details.add("第 " + (layers + 1) + " 层解码超过安全上限。");
                truncated = true;
                break;
            }
            layers++;
            current = unpacked;
            details.add(
                "第 " + layers + " 层：XOR + GZip，解出 "
                    + current.length + " 字节"
            );
        }
        if (layers == 0 && looksLikeWrapper(
            new String(source == null ? new byte[0] : source,
                0,
                Math.min(source == null ? 0 : source.length, MAX_HEADER_BYTES),
                StandardCharsets.ISO_8859_1)
        )) {
            layers = 0;
            truncated = true;
            if (details.isEmpty()) details.add("脚本使用未知包装格式，禁止执行。");
        }
        return new DecodeResult(current, layers, details, truncated);
    }

    /**
     * Turns simple NAME=$(printf '\ooo...') assignments into visible evidence.
     * This makes commands such as dd, reboot and /dev/block inspectable without
     * executing the script or a shell.
     */
    static String expandPrintfLiterals(String text) {
        if (text == null || text.isEmpty()) return "";
        StringBuilder evidence = new StringBuilder(text);
        Matcher matcher = PRINTF_HEX_ASSIGNMENT.matcher(text);
        int count = 0;
        while (matcher.find() && count < 256) {
            String value = octalToAscii(matcher.group(2));
            if (value.isEmpty()) continue;
            evidence.append("\n\n# decoded printf literal ")
                .append(matcher.group(1))
                .append("=")
                .append(value);
            count++;
        }
        return evidence.toString();
    }

    private static boolean looksLikeWrapper(String header) {
        return header.contains("SHOBF_")
            && (header.contains("od -A n -v -t u1")
                || header.contains("-A n -v -t u1"))
            && header.contains("printf");
    }

    private static Wrapper parseWrapper(String header, int dataLength) {
        Matcher offset = OFFSET_ASSIGNMENT.matcher(header);
        if (!offset.find()) return null;
        String digits = offset.group(3);
        if (digits.length() > 10) return null;
        int offsetValue;
        try {
            offsetValue = Integer.parseInt(digits);
        } catch (NumberFormatException error) {
            return null;
        }
        if (offsetValue <= 0 || offsetValue > dataLength) return null;

        Matcher keyVariableMatcher = AWK_KEY_VARIABLE.matcher(header);
        if (!keyVariableMatcher.find()) return null;
        String keyVariable = keyVariableMatcher.group(1);
        Matcher assignments = PRINTF_HEX_ASSIGNMENT.matcher(header);
        while (assignments.find()) {
            if (!keyVariable.equals(assignments.group(1))) continue;
            String hex = octalToAscii(assignments.group(2));
            if (!HEX_KEY.matcher(hex).matches() || (hex.length() & 1) != 0) {
                continue;
            }
            try {
                return new Wrapper(offsetValue - 1, hexToBytes(hex));
            } catch (IllegalArgumentException ignored) {
            }
        }
        return null;
    }

    private static byte[] unpackLayer(byte[] source, Wrapper wrapper)
        throws Exception {
        if (wrapper.offset < 0 || wrapper.offset >= source.length) return null;
        ByteArrayOutputStream xored = new ByteArrayOutputStream(
            source.length - wrapper.offset
        );
        for (int i = wrapper.offset; i < source.length; i++) {
            xored.write(
                (source[i] ^ wrapper.key[(i - wrapper.offset) % wrapper.key.length])
                    & 0xff
            );
        }
        GZIPInputStream gzip = new GZIPInputStream(
            new ByteArrayInputStream(xored.toByteArray())
        );
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[16384];
        int read;
        while ((read = gzip.read(buffer)) != -1) {
            if (output.size() + read > MAX_DECODED_BYTES) {
                gzip.close();
                return null;
            }
            output.write(buffer, 0, read);
        }
        gzip.close();
        return output.toByteArray();
    }

    private static String octalToAscii(String escaped) {
        StringBuilder value = new StringBuilder();
        Matcher matcher = OCTAL_ESCAPE.matcher(escaped);
        while (matcher.find()) {
            int code = Integer.parseInt(matcher.group(1), 8);
            if (code < 0 || code > 255) return "";
            value.append((char) code);
        }
        return value.toString();
    }

    private static byte[] hexToBytes(String hex) {
        byte[] output = new byte[hex.length() / 2];
        for (int i = 0; i < output.length; i++) {
            output[i] = (byte) Integer.parseInt(
                hex.substring(i * 2, i * 2 + 2),
                16
            );
        }
        return output;
    }

    private static String safeMessage(Throwable error) {
        String message = error.getMessage();
        return message == null || message.isEmpty()
            ? error.getClass().getSimpleName()
            : message;
    }

    private static final class Wrapper {
        final int offset;
        final byte[] key;

        Wrapper(int offset, byte[] key) {
            this.offset = offset;
            this.key = key;
        }
    }
}
