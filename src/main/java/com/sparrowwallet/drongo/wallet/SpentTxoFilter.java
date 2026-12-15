package com.sparrowwallet.drongo.wallet;

import com.sparrowwallet.drongo.protocol.Sha256Hash;

import java.util.Collection;
import java.util.Collections;

public class SpentTxoFilter implements TxoFilter {
    private final Sha256Hash replacedTxid;
    private final Collection<Sha256Hash> replacedDescendantTxids;

    public SpentTxoFilter() {
        this(null);
    }

    public SpentTxoFilter(Sha256Hash replacedTxid) {
        this(replacedTxid, Collections.emptySet());
    }

    public SpentTxoFilter(Sha256Hash replacedTxid, Collection<Sha256Hash> replacedDescendantTxids) {
        this.replacedTxid = replacedTxid;
        this.replacedDescendantTxids = replacedDescendantTxids;
    }

    @Override
    public boolean isEligible(BlockTransactionHashIndex candidate) {
        return !isSpentOrReplaced(candidate);
    }

    private boolean isSpentOrReplaced(BlockTransactionHashIndex candidate) {
        return candidate.getHash().equals(replacedTxid) || replacedDescendantTxids.contains(candidate.getHash())
                || (candidate.isSpent() && !candidate.getSpentBy().getHash().equals(replacedTxid));
    }
}
