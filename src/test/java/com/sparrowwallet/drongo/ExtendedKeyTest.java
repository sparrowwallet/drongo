package com.sparrowwallet.drongo;

import com.sparrowwallet.drongo.protocol.ScriptType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class ExtendedKeyTest {
    @AfterEach
    public void tearDown() {
        Network.set(null);
    }

    @Test
    public void headerFromScriptType() {
        Assertions.assertEquals(ExtendedKey.Header.zprv, ExtendedKey.Header.fromScriptType(ScriptType.P2WPKH, true));
        Assertions.assertEquals(ExtendedKey.Header.xprv, ExtendedKey.Header.fromScriptType(ScriptType.P2SH, true));
        Assertions.assertEquals(ExtendedKey.Header.xpub, ExtendedKey.Header.fromScriptType(ScriptType.P2SH, false));
        Network.set(Network.TESTNET);
        Assertions.assertEquals(ExtendedKey.Header.tprv, ExtendedKey.Header.fromScriptType(ScriptType.P2TR, true));
        Assertions.assertEquals(ExtendedKey.Header.tpub, ExtendedKey.Header.fromScriptType(ScriptType.P2TR, false));
    }
}
