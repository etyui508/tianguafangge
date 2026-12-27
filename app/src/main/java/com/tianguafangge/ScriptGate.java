/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

/**
 * LSPosed delivers script bytes here. This process decides allow or deny.
 * The hook itself does not.
 */
public final class ScriptGate {

    public static final String AUTHORITY = "com.tianguafangge.scriptgate";
    private static volatile boolean active;

    private ScriptGate() {}

    public static void setActive(boolean value) {
        active = value;
    }

    public static boolean isActive() {
        return active;
    }
}
