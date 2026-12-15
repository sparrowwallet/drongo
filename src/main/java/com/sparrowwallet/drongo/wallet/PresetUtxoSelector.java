package com.sparrowwallet.drongo.wallet;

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

    public PresetUtxoSelector copy() {
        PresetUtxoSelector copy = new PresetUtxoSelector(new ArrayList<>(presetUtxos), maintainOrder, requireAll);
        copy.getExcludedUtxos().addAll(excludedUtxos);
        return copy;
    }

    @Override
    public Collection<BlockTransactionHashIndex> select(long targetValue, Collection<OutputGroup> candidates) {
        List<BlockTransactionHashIndex> flattenedCandidates = candidates.stream().flatMap(outputGroup -> outputGroup.getUtxos().stream()).collect(Collectors.toList());
        List<BlockTransactionHashIndex> utxos = new ArrayList<>();

        //Don't use equals() here as we don't want to consider height which may change as txes are confirmed, and return the candidates as they carry the current height
        for(BlockTransactionHashIndex presetUtxo : presetUtxos) {
            flattenedCandidates.stream().filter(candidate -> candidate.getHash().equals(presetUtxo.getHash()) && candidate.getIndex() == presetUtxo.getIndex())
                    .findFirst().ifPresent(utxos::add);
        }

        if(requireAll && utxos.size() < presetUtxos.size()) {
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
