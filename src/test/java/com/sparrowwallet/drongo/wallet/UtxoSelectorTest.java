package com.sparrowwallet.drongo.wallet;

import com.sparrowwallet.drongo.protocol.ScriptType;
import com.sparrowwallet.drongo.protocol.Sha256Hash;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;

public class UtxoSelectorTest {
    private static final double FEE_RATE = 10.0;
    private static final long INPUT_WEIGHT_UNITS = 272;

    private static final Sha256Hash PRESET_TXID = Sha256Hash.wrap("1111111111111111111111111111111111111111111111111111111111111111");

    private static int index = 0;

    private static OutputGroup group(long value) {
        return group(new BlockTransactionHashIndex(Sha256Hash.ZERO_HASH, 900, null, null, index++, value));
    }

    private static OutputGroup group(BlockTransactionHashIndex utxo) {
        OutputGroup outputGroup = new OutputGroup(ScriptType.P2WPKH, 1000, INPUT_WEIGHT_UNITS, FEE_RATE, FEE_RATE);
        outputGroup.add(utxo, true, false);
        return outputGroup;
    }

    private static List<OutputGroup> groups(BlockTransactionHashIndex... utxos) {
        return Arrays.stream(utxos).map(UtxoSelectorTest::group).toList();
    }

    private static BlockTransactionHashIndex utxo(int height, long index) {
        return new BlockTransactionHashIndex(PRESET_TXID, height, null, null, index, 100_000);
    }

    //Two coins worth 10,240 sats after fees at 10 sat/vB, with three dust coins whose effective values sum to -1,140
    private static List<OutputGroup> poolWithDust() {
        List<OutputGroup> pool = new ArrayList<>(List.of(group(5800), group(5800)));
        for(int i = 0; i < 3; i++) {
            OutputGroup dust = group(300);
            Assertions.assertTrue(dust.getEffectiveValue() < 0);
            pool.add(dust);
        }

        return pool;
    }

    private static void assertSelectsOnlyTheCoins(Collection<BlockTransactionHashIndex> selected) {
        Assertions.assertEquals(2, selected.size());
        Assertions.assertTrue(selected.stream().allMatch(utxo -> utxo.getValue() == 5800));
    }

    @Test
    public void knapsackIgnoresDust() {
        for(int i = 0; i < 20; i++) {
            assertSelectsOnlyTheCoins(new KnapsackUtxoSelector(0).select(10000, poolWithDust()));
        }
    }

    @Test
    public void branchAndBoundIgnoresDust() {
        assertSelectsOnlyTheCoins(new BnBUtxoSelector(0, 1000).select(10000, poolWithDust()));
    }

    @Test
    public void presetCopyKeepsRequireAll() {
        BlockTransactionHashIndex first = utxo(900, 0);
        BlockTransactionHashIndex second = utxo(900, 1);
        BlockTransactionHashIndex excluded = utxo(900, 2);
        PresetUtxoSelector selector = new PresetUtxoSelector(new ArrayList<>(List.of(first, second)), false, true);
        selector.getExcludedUtxos().add(excluded);

        PresetUtxoSelector copy = selector.copy();
        copy.getPresetUtxos().add(excluded);
        Assertions.assertEquals(List.of(first, second), new ArrayList<>(selector.getPresetUtxos()));
        Assertions.assertEquals(List.of(excluded), new ArrayList<>(copy.getExcludedUtxos()));
        Assertions.assertTrue(copy.select(1000, groups(first, second)).isEmpty());
        Assertions.assertEquals(List.of(first, second, excluded), new ArrayList<>(copy.select(1000, groups(excluded, second, first))));
    }

    @Test
    public void presetCopyWithoutRequireAll() {
        BlockTransactionHashIndex first = utxo(900, 0);
        BlockTransactionHashIndex second = utxo(900, 1);
        PresetUtxoSelector copy = new PresetUtxoSelector(new ArrayList<>(List.of(first, second)), new ArrayList<>()).copy();
        Assertions.assertEquals(List.of(second), new ArrayList<>(copy.select(1000, groups(second))));
    }

    @Test
    public void presetMatchesByOutpointAfterConfirmation() {
        BlockTransactionHashIndex unconfirmed = utxo(0, 0);
        BlockTransactionHashIndex confirmed = utxo(900, 0);
        BlockTransactionHashIndex other = utxo(900, 1);

        Collection<BlockTransactionHashIndex> required = new PresetUtxoSelector(List.of(unconfirmed, other), false, true).select(1000, groups(other, confirmed));
        Assertions.assertEquals(2, required.size());
        Assertions.assertTrue(required.stream().allMatch(utxo -> utxo.getHeight() == 900));

        Collection<BlockTransactionHashIndex> ordered = new PresetUtxoSelector(List.of(unconfirmed, other), true, false).select(1000, groups(other, confirmed));
        Assertions.assertEquals(List.of(confirmed, other), new ArrayList<>(ordered));
    }
}
