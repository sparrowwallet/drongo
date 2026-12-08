package com.sparrowwallet.drongo.wallet;

import com.sparrowwallet.drongo.protocol.ScriptType;
import com.sparrowwallet.drongo.protocol.Sha256Hash;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

public class PresetUtxoSelectorTest {
    private static final Sha256Hash FIRST_TXID = Sha256Hash.wrap("1111111111111111111111111111111111111111111111111111111111111111");
    private static final Sha256Hash SECOND_TXID = Sha256Hash.wrap("2222222222222222222222222222222222222222222222222222222222222222");
    private static final double FEE_RATE = 10.0;

    private static BlockTransactionHashIndex utxo(Sha256Hash txid, int height, long index) {
        return new BlockTransactionHashIndex(txid, height, null, null, index, 10000);
    }

    private static List<OutputGroup> candidates(BlockTransactionHashIndex... utxos) {
        List<OutputGroup> groups = new ArrayList<>();
        for(BlockTransactionHashIndex utxo : utxos) {
            OutputGroup outputGroup = new OutputGroup(ScriptType.P2WPKH, 1000, 272, FEE_RATE, FEE_RATE);
            outputGroup.add(utxo, true, false);
            groups.add(outputGroup);
        }

        return groups;
    }

    /**
     * A preset is matched by its outpoint alone, as its height changes when its transaction confirms, and the candidates are selected in their own order.
     */
    @Test
    public void selectsTheCandidatesMatchingAPresetOutpointInCandidateOrder() {
        BlockTransactionHashIndex first = utxo(FIRST_TXID, 900, 0);
        BlockTransactionHashIndex second = utxo(FIRST_TXID, 900, 1);
        BlockTransactionHashIndex third = utxo(SECOND_TXID, 900, 0);
        BlockTransactionHashIndex fourth = utxo(SECOND_TXID, 900, 1);

        //Presets held from before the transactions confirmed, in another order
        List<BlockTransactionHashIndex> presets = List.of(utxo(SECOND_TXID, 0, 1), utxo(FIRST_TXID, 0, 0));
        Collection<BlockTransactionHashIndex> selected = new PresetUtxoSelector(presets).select(0, candidates(first, second, third, fourth));

        Assertions.assertEquals(List.of(first, fourth), new ArrayList<>(selected));
    }

    @Test
    public void selectsNothingWhereNoCandidateIsPreset() {
        List<BlockTransactionHashIndex> presets = List.of(utxo(SECOND_TXID, 900, 5));
        Assertions.assertTrue(new PresetUtxoSelector(presets).select(0, candidates(utxo(FIRST_TXID, 900, 0), utxo(SECOND_TXID, 900, 0))).isEmpty());
    }

    /**
     * An outpoint preset more than once selects its candidate as many times, as each preset was compared with every candidate before.
     */
    @Test
    public void selectsACandidateOncePerMatchingPreset() {
        BlockTransactionHashIndex first = utxo(FIRST_TXID, 900, 0);
        List<BlockTransactionHashIndex> presets = List.of(first, utxo(FIRST_TXID, 900, 0));
        Collection<BlockTransactionHashIndex> selected = new PresetUtxoSelector(presets).select(0, candidates(first, utxo(SECOND_TXID, 900, 0)));

        Assertions.assertEquals(List.of(first, first), new ArrayList<>(selected));
    }

    @Test
    public void requiringAllSelectsNothingWhereAPresetIsNotACandidate() {
        BlockTransactionHashIndex first = utxo(FIRST_TXID, 900, 0);
        List<BlockTransactionHashIndex> presets = List.of(first, utxo(SECOND_TXID, 900, 0));

        Assertions.assertTrue(new PresetUtxoSelector(presets, false, true).select(0, candidates(first)).isEmpty());
    }

    @Test
    public void maintainingOrderSelectsThePresetsWhereAllAreCandidates() {
        BlockTransactionHashIndex first = utxo(FIRST_TXID, 900, 0);
        BlockTransactionHashIndex second = utxo(SECOND_TXID, 900, 0);
        List<BlockTransactionHashIndex> presets = List.of(second, first);

        Assertions.assertSame(presets, new PresetUtxoSelector(presets, true, false).select(0, candidates(first, second)));
    }
}
