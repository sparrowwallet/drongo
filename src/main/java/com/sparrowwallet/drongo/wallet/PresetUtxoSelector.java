package com.sparrowwallet.drongo.wallet;

import com.sparrowwallet.drongo.protocol.HashIndex;

import java.util.*;
import java.util.stream.Collectors;

public class PresetUtxoSelector extends SingleSetUtxoSelector {
    private final Collection<BlockTransactionHashIndex> presetUtxos;
    private final Collection<BlockTransactionHashIndex> excludedUtxos;
    private final boolean maintainOrder;
    private final boolean requireAll;

    public PresetUtxoSelector(Collection<BlockTransactionHashIndex> presetUtxos) {
        this(presetUtxos, new ArrayList<>());
    }

    public PresetUtxoSelector(Collection<BlockTransactionHashIndex> presetUtxos, Collection<BlockTransactionHashIndex> excludedUtxos) {
        this.presetUtxos = presetUtxos;
        this.excludedUtxos = excludedUtxos;
        this.maintainOrder = false;
        this.requireAll = false;
    }

    public PresetUtxoSelector(Collection<BlockTransactionHashIndex> presetUtxos, boolean maintainOrder, boolean requireAll) {
        this.presetUtxos = presetUtxos;
        this.excludedUtxos = new ArrayList<>();
        this.maintainOrder = maintainOrder;
        this.requireAll = requireAll;
    }

    @Override
    public Collection<BlockTransactionHashIndex> select(long targetValue, Collection<OutputGroup> candidates) {
        List<BlockTransactionHashIndex> flattenedCandidates = candidates.stream().flatMap(outputGroup -> outputGroup.getUtxos().stream()).collect(Collectors.toList());
        List<BlockTransactionHashIndex> utxos = new ArrayList<>();

        //Don't use equals() here as we don't want to consider height which may change as txes are confirmed
        //The presets are counted by outpoint so that each candidate is looked up rather than compared with every preset
        Map<HashIndex, Integer> presetOutpoints = new HashMap<>();
        for(BlockTransactionHashIndex presetUtxo : presetUtxos) {
            presetOutpoints.merge(new HashIndex(presetUtxo.getHash(), presetUtxo.getIndex()), 1, Integer::sum);
        }

        for(BlockTransactionHashIndex candidate : flattenedCandidates) {
            int presets = presetOutpoints.getOrDefault(new HashIndex(candidate.getHash(), candidate.getIndex()), 0);
            for(int i = 0; i < presets; i++) {
                utxos.add(candidate);
            }
        }

        Set<BlockTransactionHashIndex> utxosSet = new HashSet<>(utxos);
        if(maintainOrder && utxosSet.containsAll(presetUtxos)) {
            return presetUtxos;
        } else if(requireAll && !utxosSet.containsAll(presetUtxos)) {
            return Collections.emptyList();
        }

        return utxos;
    }

    public Collection<BlockTransactionHashIndex> getPresetUtxos() {
        return presetUtxos;
    }

    public Collection<BlockTransactionHashIndex> getExcludedUtxos() {
        return excludedUtxos;
    }

    public TxoFilter asExcludeTxoFilter() {
        List<BlockTransactionHashIndex> utxos = new ArrayList<>();
        utxos.addAll(presetUtxos);
        utxos.addAll(excludedUtxos);
        return new ExcludeTxoFilter(utxos);
    }

    @Override
    public boolean shuffleInputs() {
        return !maintainOrder;
    }
}
