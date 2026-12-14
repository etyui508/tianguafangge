/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import org.json.JSONArray;
import org.json.JSONObject;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 公共风险特征规则库。
 * 供 MainActivity（文件/应用扫描）与 GuardService（后台进程/模块扫描）共同复用。
 * 内置规则可被经过签名校验的联网规则包原子替换，匹配过程本身不执行脚本。
 */
public final class VirusRules {

    private VirusRules() {}

    public static final String BUILTIN_VERSION = "2026.11.27.1";
    private static final Set<String> BUILTIN_BLACKLISTED_HASHES = new HashSet<String>(Arrays.asList(
        "c1a878014aa79fee12a57b5eab3176d2e5cbe73f659932d190edf6bd8b1a203a",
        "baa21fb0b7b971905e544d106acf2b8a76d820e91eec2a1ca9096279f8ae6086",
        "fad43a7525924598df114f2e86cbdae8c20a6821618882448da30ae7065d0323",
        "c80ccd2b56c30fac8f524faa3ad4ad1c48880f9f919c5d96da912e9bf24b8555",
        "d1e627bc30e2057c7ad042c69d1c6f97e0083cfd7e5bf658d57f1d0ebdc10d36"
    ));
    private static final Set<String> STANDALONE_HIGH_RULE_IDS = new HashSet<String>(Arrays.asList(
        "SG016", "SG019", "SG033", "SG034", "SG045",
        "SG048", "SG065", "SG071", "SG076"
    ));
    private static final int DANGER_SCORE_THRESHOLD = 60;

    // ============================================================
    // 一、脚本 / 文本中的高危命令特征（沿用并扩充原工程规则）
    // ============================================================
    private static final String[] PATTERN_STRINGS = {
        "dd\\s+.*if=/dev/(zero|urandom).*of=/dev/block",
        "rm\\s+-[a-zA-Z]*[rf][a-zA-Z]*\\s+/(data|system|boot|persist|sdcard)(\\s|$|/)(?!adb|local|tmp)",
        "(curl|wget)\\s+.*\\|\\s*(sh|bash)",
        "(mkfs\\.|make_ext4fs|sgdisk|parted)",
        "chmod\\s+[0-7]{3}.*&&.*(exec|sh|bash|\\./)",
        "/dev/(urandom|zero|random).*(>|\\||exec|chmod)",
        "head\\s+-c.*sed",
        "\\$T.*chmod\\s+777",
        "base64\\s+-d",
        "skip=[0-9]+",
        "trap\\s+.*rm\\s+-fr",
        "exec\\s+su\\s+-c",
        "tail\\s+-n\\s+\\+",
        "unmask\\s+",
        "mktemp\\s+-d",
        "gztmp",
        "format\\s+/",
        "flash\\s+.*boot\\.img",
        "recovery\\s+--wipe",
        "am\\s+kill\\s+all",
        "pm\\s+uninstall\\s+--user\\s+0\\s+android",
        "dd\\s+[^\\n]*(?:of=/dev/(?:block|sd|mmcblk|nvme)|/dev/block/)",
        "(?:blkdiscard|wipefs)\\s+[^\\n]*(?:/dev/block|/dev/sd|/dev/mmcblk|/dev/nvme)",
        "(?:sgdisk|parted|mkfs\\.)[^\\n]*(?:/dev/block|/dev/sd|/dev/mmcblk|/dev/nvme)",
        "(?:svc\\s+power\\s+reboot|setprop\\s+sys\\.powerctl\\s+reboot|reboot\\s+-f)",
        "(?:bc_gpt_done|bc_delete_done|brickcam|bc_touchguard)",
        "pm\\s+install[^\\n]{0,200}\\.apk",
        "/data/local/tmp/[^\\n]{0,200}\\.apk"
    };
    private static final String[] PATTERN_SEVERITIES = {
        "critical",
        "critical",
        "critical",
        "critical",
        "high",
        "high",
        "medium",
        "high",
        "medium",
        "medium",
        "high",
        "medium",
        "low",
        "low",
        "low",
        "medium",
        "critical",
        "critical",
        "critical",
        "medium",
        "critical",
        "critical",
        "critical",
        "critical",
        "high",
        "critical",
        "medium",
        "medium"
    };

    private static final class Rule {
        final String id;
        final String name;
        final String severity;
        final int weight;
        final boolean standalone;
        final Pattern pattern;
        final List<String> tags;

        Rule(
            String id,
            String name,
            String severity,
            boolean standalone,
            Pattern pattern,
            List<String> tags
        ) {
            this.id = id;
            this.name = name;
            this.severity = severity;
            this.weight = severityWeight(severity);
            this.standalone = standalone;
            this.pattern = pattern;
            this.tags = tags == null
                ? Collections.<String>emptyList()
                : Collections.unmodifiableList(new ArrayList<String>(tags));
        }
    }

    public static final class DangerHit {
        public final String ruleId;
        public final String ruleName;
        public final String severity;
        public final int line;
        public final String excerpt;
        public final List<String> tags;

        DangerHit(
            String ruleId,
            String ruleName,
            String severity,
            int line,
            String excerpt,
            List<String> tags
        ) {
            this.ruleId = ruleId;
            this.ruleName = ruleName;
            this.severity = severity;
            this.line = line;
            this.excerpt = excerpt;
            this.tags = tags;
        }
    }

    private static volatile Rule[] activeRules;
    private static volatile String ruleVersion = BUILTIN_VERSION;
    private static volatile int ruleCount;
    private static volatile boolean remoteRules;
    private static volatile Set<String> blacklistedHashes =
        new HashSet<String>(BUILTIN_BLACKLISTED_HASHES);

    static {
        Rule[] rules = new Rule[PATTERN_STRINGS.length];
        for (int i = 0; i < PATTERN_STRINGS.length; i++) {
            rules[i] = new Rule(
                String.format("BUILTIN-%03d", i + 1),
                "内置危险行为规则 " + (i + 1),
                PATTERN_SEVERITIES[i],
                "critical".equals(PATTERN_SEVERITIES[i]),
                Pattern.compile(PATTERN_STRINGS[i]),
                Collections.<String>emptyList()
            );
        }
        activeRules = rules;
        ruleCount = rules.length;
    }

    /** 判断一段文本是否达到危险证据阈值。 */
    public static boolean containsDanger(String text) {
        if (text == null || text.length() == 0) return false;
        int score = 0;
        boolean standaloneDanger = false;
        for (Rule rule : activeRules) {
            if (!rule.pattern.matcher(text).find()) continue;
            score += rule.weight;
            if (rule.standalone || "critical".equals(rule.severity)) {
                standaloneDanger = true;
            }
        }
        return standaloneDanger || score >= DANGER_SCORE_THRESHOLD;
    }

    public static String getRuleVersion() {
        return ruleVersion;
    }

    public static int getRuleCount() {
        return ruleCount;
    }

    public static boolean isRemoteRules() {
        return remoteRules;
    }

    public static int getBlacklistCount() {
        return blacklistedHashes.size();
    }

    public static boolean isBlacklistedHash(String sha256) {
        return sha256 != null && blacklistedHashes.contains(sha256.toLowerCase());
    }

    public static String sha256Hex(byte[] data) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte value : digest) {
                sb.append(String.format("%02x", value & 0xff));
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    /**
     * 原子替换运行中的规则集。任何一条规则无效时整包拒绝，不会留下半更新状态。
     */
    public static synchronized boolean installRemoteRules(
        String version,
        JSONArray rules,
        JSONArray hashes
    ) {
        if (version == null || !version.matches("[0-9A-Za-z._-]{1,64}")) return false;
        if (rules == null || rules.length() < 10 || rules.length() > 512) return false;
        Rule[] compiled = new Rule[rules.length()];
        for (int i = 0; i < rules.length(); i++) {
            JSONObject item = rules.optJSONObject(i);
            if (item == null) return false;
            String id = item.optString("id", "");
            String name = item.optString("name", id);
            String severity = item.optString("severity", "medium").toLowerCase();
            String pattern = item.optString("pattern", "");
            if (pattern.isEmpty() || pattern.length() > 65536) return false;
            List<String> tags = new ArrayList<String>();
            JSONArray tagArray = item.optJSONArray("tags");
            if (tagArray != null) {
                for (int tagIndex = 0; tagIndex < tagArray.length() && tagIndex < 16; tagIndex++) {
                    String tag = tagArray.optString(tagIndex, "").trim();
                    if (!tag.isEmpty() && !tags.contains(tag)) tags.add(tag);
                }
            }
            try {
                compiled[i] = new Rule(
                    id,
                    name,
                    severity,
                    STANDALONE_HIGH_RULE_IDS.contains(id)
                        || "critical".equals(severity),
                    Pattern.compile(
                        pattern,
                        Pattern.CASE_INSENSITIVE | Pattern.MULTILINE
                    ),
                    tags
                );
            } catch (Exception e) {
                return false;
            }
        }
        Set<String> nextHashes = new HashSet<String>(BUILTIN_BLACKLISTED_HASHES);
        if (hashes != null) {
            for (int i = 0; i < hashes.length(); i++) {
                JSONObject item = hashes.optJSONObject(i);
                if (item == null) return false;
                String digest = item.optString("sha256", "").toLowerCase();
                if (!digest.matches("[0-9a-f]{64}")) return false;
                nextHashes.add(digest);
            }
        }
        activeRules = compiled;
        ruleCount = compiled.length;
        ruleVersion = version;
        remoteRules = true;
        blacklistedHashes = nextHashes;
        return true;
    }

    /** 返回命中的特征行（用于结果展示），每行截断到 maxLen。 */
    public static List<String> findDangerLines(String content, int maxLen) {
        List<String> hits = new ArrayList<String>();
        for (DangerHit hit : findDangerHits(content, maxLen)) {
            StringBuilder line = new StringBuilder();
            line.append("第 ").append(hit.line).append(" 行");
            if (!hit.ruleId.isEmpty()) {
                line.append(" [").append(hit.ruleId);
                if (!hit.ruleName.isEmpty()) line.append(" ").append(hit.ruleName);
                line.append("]");
            }
            line.append(": ").append(hit.excerpt);
            hits.add(line.toString());
        }
        return hits;
    }

    /**
     * 返回达到危险阈值后的结构化证据。低于阈值的单条弱特征不会作为危险结果返回。
     */
    public static List<DangerHit> findDangerHits(String content, int maxLen) {
        List<DangerHit> hits = new ArrayList<DangerHit>();
        if (content == null || content.isEmpty()) return hits;
        String[] lines = content.split("\n", -1);
        int[] lineStarts = new int[lines.length];
        int offset = 0;
        for (int i = 0; i < lines.length; i++) {
            lineStarts[i] = offset;
            offset += lines[i].length() + 1;
        }

        int score = 0;
        boolean standaloneDanger = false;
        Rule[] snapshot = activeRules;
        for (Rule rule : snapshot) {
            Matcher matcher = rule.pattern.matcher(content);
            if (!matcher.find()) continue;
            score += rule.weight;
            if (rule.standalone || "critical".equals(rule.severity)) {
                standaloneDanger = true;
            }
            int line = lineForOffset(lineStarts, matcher.start());
            String excerpt = lines[line];
            if (excerpt.length() > maxLen) excerpt = excerpt.substring(0, maxLen) + "...";
            hits.add(new DangerHit(
                rule.id,
                rule.name,
                rule.severity,
                line + 1,
                excerpt,
                rule.tags
            ));
        }
        if (!standaloneDanger && score < DANGER_SCORE_THRESHOLD) {
            hits.clear();
        }
        return hits;
    }

    private static int severityWeight(String severity) {
        if ("critical".equals(severity)) return 60;
        if ("high".equals(severity)) return 35;
        if ("medium".equals(severity)) return 15;
        if ("low".equals(severity)) return 5;
        return 1;
    }

    private static int lineForOffset(int[] lineStarts, int offset) {
        int low = 0;
        int high = lineStarts.length - 1;
        while (low <= high) {
            int middle = (low + high) >>> 1;
            if (lineStarts[middle] <= offset) low = middle + 1;
            else high = middle - 1;
        }
        return Math.max(0, high);
    }

    // ============================================================
    // 二、应用高危权限表（静态安装包风险评估用）
    // ============================================================
    private static final Set<String> DANGEROUS_PERMISSIONS = new HashSet<String>(Arrays.asList(
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.CALL_PHONE",
        "android.permission.PROCESS_OUTGOING_CALLS",
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.READ_PHONE_STATE",
        "android.permission.READ_PHONE_NUMBERS",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.WRITE_SECURE_SETTINGS",
        "android.permission.MANAGE_EXTERNAL_STORAGE",
        "android.permission.GET_ACCOUNTS",
        "android.permission.USE_CREDENTIALS"
    ));

    public static boolean isDangerousPermission(String perm) {
        return perm != null && DANGEROUS_PERMISSIONS.contains(perm);
    }

}
