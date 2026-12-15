package com.sparrowwallet.drongo.protocol;

import com.sparrowwallet.drongo.KeyDerivation;
import com.sparrowwallet.drongo.Network;
import com.sparrowwallet.drongo.Utils;
import com.sparrowwallet.drongo.address.*;
import com.sparrowwallet.drongo.policy.PolicyType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class ScriptTypeTest {
    @AfterEach
    public void tearDown() {
        Network.set(null);
    }

    @Test
    public void silentPaymentsPolicyDefaultsToBip352Derivation() {
        Network.set(Network.MAINNET);
        Assertions.assertEquals("m/352'/0'/0'", ScriptType.P2TR.getDefaultDerivationPath(PolicyType.SINGLE_SP));
        Assertions.assertEquals(KeyDerivation.parsePath("m/352'/0'/0'"), ScriptType.P2TR.getDefaultDerivation(PolicyType.SINGLE_SP));
        Assertions.assertEquals(KeyDerivation.parsePath("m/352'/0'/2'"), ScriptType.P2TR.getDefaultDerivation(PolicyType.SINGLE_SP, 2));

        Network.set(Network.TESTNET);
        Assertions.assertEquals("m/352'/1'/0'", ScriptType.P2TR.getDefaultDerivationPath(PolicyType.SINGLE_SP));
    }

    @Test
    public void otherPoliciesKeepTheScriptTypeDefault() {
        Network.set(Network.MAINNET);
        Assertions.assertEquals(ScriptType.P2TR.getDefaultDerivationPath(), ScriptType.P2TR.getDefaultDerivationPath(PolicyType.SINGLE_HD));
        Assertions.assertEquals(ScriptType.P2TR.getDefaultDerivation(), ScriptType.P2TR.getDefaultDerivation(PolicyType.SINGLE_HD));
        Assertions.assertEquals(ScriptType.P2WSH.getDefaultDerivation(3), ScriptType.P2WSH.getDefaultDerivation(PolicyType.MULTI_HD, 3));
        Assertions.assertEquals(ScriptType.P2WPKH.getDefaultDerivation(), ScriptType.P2WPKH.getDefaultDerivation(null));
    }

    @Test
    public void multisigScriptNeedsCountsOfKeysAndSignatures() {
        String key = "21" + "02" + "11".repeat(32);

        Assertions.assertTrue(ScriptType.MULTISIG.isScriptType(new Script(Utils.hexToBytes("51" + key + "51ae"))));
        //A push or another opcode in place of either count
        Assertions.assertFalse(ScriptType.MULTISIG.isScriptType(new Script(Utils.hexToBytes("0101" + key + "51ae"))));
        Assertions.assertFalse(ScriptType.MULTISIG.isScriptType(new Script(Utils.hexToBytes("76" + key + "51ae"))));
        Assertions.assertFalse(ScriptType.MULTISIG.isScriptType(new Script(Utils.hexToBytes("51" + key + "76ae"))));
    }

    /**
     * An output is dust to the nodes relaying it by a rule that does not look at how it will be spent: its own size, and that of a P2WPKH input
     * where it pays to a witness program or a P2PKH input where it does not, at the dust relay fee rate.
     */
    @Test
    public void dustThresholdIsThatOfRelayingNodes() {
        Assertions.assertEquals(546, dustThreshold(new P2PKHAddress(new byte[20])));
        Assertions.assertEquals(540, dustThreshold(new P2SHAddress(new byte[20])));
        Assertions.assertEquals(294, dustThreshold(new P2WPKHAddress(new byte[20])));
        Assertions.assertEquals(330, dustThreshold(new P2WSHAddress(new byte[32])));
        Assertions.assertEquals(330, dustThreshold(new P2TRAddress(new byte[32])));
        Assertions.assertEquals(240, dustThreshold(new P2AAddress(new byte[] {0x4e, 0x73})));
    }

    private static long dustThreshold(Address address) {
        TransactionOutput output = new TransactionOutput(new Transaction(), 1L, address.getOutputScript());
        return address.getScriptType().getDustThreshold(output, Transaction.DUST_RELAY_TX_FEE);
    }
}
