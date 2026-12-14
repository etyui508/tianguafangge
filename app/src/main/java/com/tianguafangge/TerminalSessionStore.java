/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.UUID;

/**
 * Persists terminal output and the running marker so an Activity restart or a
 * process killed by a script does not leave the user on a blank screen.
 */
final class TerminalSessionStore {

    private static final String PREFS = "terminal_session_v2";
    private static final String KEY_OUTPUT = "output";
    private static final String KEY_SELECTED_TAB = "selected_tab";
    private static final String KEY_RUNNING = "running";
    private static final String KEY_PROCESS_TOKEN = "process_token";
    private static final String KEY_COMMAND = "command";
    private static final String KEY_STARTED_AT = "started_at";
    private static final int MAX_OUTPUT_CHARS = 60000;
    private static final String PROCESS_TOKEN = UUID.randomUUID().toString();

    private TerminalSessionStore() {}

    static void saveOutput(Context context, String output) {
        preferences(context).edit()
            .putString(KEY_OUTPUT, limitOutput(output))
            .apply();
    }

    static String loadOutput(Context context) {
        return preferences(context).getString(
            KEY_OUTPUT,
            "甜瓜终端已就绪。"
        );
    }

    static void setSelectedTab(Context context, int tab) {
        preferences(context).edit()
            .putInt(KEY_SELECTED_TAB, Math.max(0, Math.min(3, tab)))
            .apply();
    }

    static int selectedTab(Context context) {
        return preferences(context).getInt(KEY_SELECTED_TAB, 0);
    }

    /**
     * Writes the marker synchronously. If the script kills this process, the
     * next launch sees the old token and can show the terminal instead of white.
     */
    static void begin(Context context, String command) {
        preferences(context).edit()
            .putBoolean(KEY_RUNNING, true)
            .putString(KEY_PROCESS_TOKEN, PROCESS_TOKEN)
            .putString(KEY_COMMAND, command == null ? "" : command)
            .putLong(KEY_STARTED_AT, System.currentTimeMillis())
            .commit();
    }

    static void complete(Context context) {
        preferences(context).edit()
            .putBoolean(KEY_RUNNING, false)
            .apply();
    }

    /**
     * Returns a recovery message once after the process died while a terminal
     * command was marked as running.
     */
    static String consumeInterruptedMessage(Context context) {
        SharedPreferences prefs = preferences(context);
        if (!prefs.getBoolean(KEY_RUNNING, false)) return "";
        String oldToken = prefs.getString(KEY_PROCESS_TOKEN, "");
        if (PROCESS_TOKEN.equals(oldToken)) return "";
        String command = prefs.getString(KEY_COMMAND, "");
        prefs.edit()
            .putBoolean(KEY_RUNNING, false)
            .commit();
        StringBuilder message = new StringBuilder();
        message.append("\n\n[进程恢复] 上次终端命令执行期间甜瓜防格进程被终止。\n");
        if (!command.isEmpty()) {
            message.append("命令：").append(command).append("\n");
        }
        message.append("已自动阻止重复执行；请先检查脚本和手机状态。");
        return message.toString();
    }

    static String limitOutput(String output) {
        if (output == null) return "";
        String cleaned = stripTerminalControls(output);
        if (cleaned.length() <= MAX_OUTPUT_CHARS) return cleaned;
        return "[终端输出过长，仅保留最后 "
            + MAX_OUTPUT_CHARS + " 个字符]\n"
            + cleaned.substring(cleaned.length() - MAX_OUTPUT_CHARS);
    }

    private static String stripTerminalControls(String input) {
        StringBuilder output = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            char value = input.charAt(i);
            if (value == 0x1b) {
                int next = i + 1;
                if (next < input.length() && input.charAt(next) == '[') {
                    next++;
                    while (next < input.length()) {
                        char sequence = input.charAt(next++);
                        if (sequence >= '@' && sequence <= '~') break;
                    }
                    i = next - 1;
                }
                continue;
            }
            if (value == '\n' || value == '\r' || value == '\t') {
                output.append(value);
            } else if (value >= 0x20 && value != 0x7f) {
                output.append(value);
            }
        }
        return output.toString();
    }

    private static SharedPreferences preferences(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
