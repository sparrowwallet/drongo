package com.sparrowwallet.drongo.wallet;

import com.sparrowwallet.drongo.ExtendedKey;
import com.sparrowwallet.drongo.KeyDerivation;
import com.sparrowwallet.drongo.KeyPurpose;
import com.sparrowwallet.drongo.Utils;
import com.sparrowwallet.drongo.address.Address;
import com.sparrowwallet.drongo.address.InvalidAddressException;
import com.sparrowwallet.drongo.address.P2TRAddress;
import com.sparrowwallet.drongo.address.P2WPKHAddress;
import com.sparrowwallet.drongo.bip47.InvalidPaymentCodeException;
import com.sparrowwallet.drongo.bip47.PaymentCode;
import com.sparrowwallet.drongo.bip47.PaymentCodeTest;
import com.sparrowwallet.drongo.crypto.*;
import com.sparrowwallet.drongo.policy.Policy;
import com.sparrowwallet.drongo.psbt.PSBT;
import com.sparrowwallet.drongo.psbt.PSBTInput;
import com.sparrowwallet.drongo.psbt.PSBTOutput;
import com.sparrowwallet.drongo.policy.PolicyType;
import com.sparrowwallet.drongo.protocol.*;
import com.sparrowwallet.drongo.silentpayments.InvalidSilentPaymentException;
import com.sparrowwallet.drongo.silentpayments.SilentPayment;
import com.sparrowwallet.drongo.silentpayments.SilentPaymentAddress;
import com.sparrowwallet.drongo.silentpayments.SilentPaymentScanAddress;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.util.Collections;
import java.util.Currency;
import java.util.Date;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

public class WalletTest {
    //An unrelated silent payments wallet to send to
    private static final String SP_SCAN_ADDRESS = "spscan1qu6d9s9lfd3a99nckpjw7as602lg0950wvcfwg7g4kakhsp32r57qx4853d0ylm42uewydgx6xgz0v20hgthsk2kr84f96jls3q0jywktrv8us5";

    @Test
    public void outputMissingFromUpdateKeepsLabelAndStatus() throws MnemonicException {
        DeterministicSeed seed = new DeterministicSeed("absent essay fox snake vast pumpkin height crouch silent bulb excuse razor", "", 0, DeterministicSeed.Type.BIP39);
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_HD);
        wallet.setScriptType(ScriptType.P2WPKH);
        wallet.getKeystores().add(Keystore.fromSeed(seed, PolicyType.SINGLE_HD, wallet.getScriptType().getDefaultDerivation()));
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_HD, ScriptType.P2WPKH, wallet.getKeystores(), 1));
        WalletNode node = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();

        Sha256Hash hash = Sha256Hash.wrap("1111111111111111111111111111111111111111111111111111111111111111");
        Sha256Hash spendHash = Sha256Hash.wrap("2222222222222222222222222222222222222222222222222222222222222222");
        BlockTransactionHashIndex spentBy = new BlockTransactionHashIndex(spendHash, 0, null, null, 0, 10_000);
        spentBy.setLabel("spend");
        BlockTransactionHashIndex frozen = new BlockTransactionHashIndex(hash, 100, null, null, 0, 10_000);
        frozen.setLabel("dust");
        frozen.setStatus(Status.FROZEN);
        BlockTransactionHashIndex spent = new BlockTransactionHashIndex(hash, 100, null, null, 1, 10_000, spentBy);
        node.updateTransactionOutputs(wallet, Set.of(frozen, spent));

        //Both outputs are briefly missing from the history, then return
        node.updateTransactionOutputs(wallet, Collections.emptySet());
        Assertions.assertTrue(node.getTransactionOutputs().isEmpty());

        BlockTransactionHashIndex returnedSpentBy = new BlockTransactionHashIndex(spentBy.getHash(), 0, null, null, 0, 10_000);
        BlockTransactionHashIndex returnedFrozen = new BlockTransactionHashIndex(hash, 100, null, null, 0, 10_000);
        BlockTransactionHashIndex returnedSpent = new BlockTransactionHashIndex(hash, 100, null, null, 1, 10_000, returnedSpentBy);
        node.updateTransactionOutputs(wallet, Set.of(returnedFrozen, returnedSpent));

        Assertions.assertEquals("dust", returnedFrozen.getLabel());
        Assertions.assertEquals(Status.FROZEN, returnedFrozen.getStatus());
        Assertions.assertEquals("spend", returnedSpentBy.getLabel());
        Assertions.assertTrue(wallet.getDetachedLabels().isEmpty());
    }

    private static Wallet getSingleSigWallet() throws MnemonicException {
        DeterministicSeed seed = new DeterministicSeed("absent essay fox snake vast pumpkin height crouch silent bulb excuse razor", "", 0, DeterministicSeed.Type.BIP39);
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_HD);
        wallet.setScriptType(ScriptType.P2WPKH);
        wallet.getKeystores().add(Keystore.fromSeed(seed, PolicyType.SINGLE_HD, wallet.getScriptType().getDefaultDerivation()));
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_HD, ScriptType.P2WPKH, wallet.getKeystores(), 1));
        wallet.setStoredBlockHeight(800000);

        return wallet;
    }

    @Test
    public void outputMissingFromUpdateKeepsOnlyLabelsNotTakenFromAddress() throws MnemonicException {
        Wallet wallet = getSingleSigWallet();
        WalletNode node = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();
        node.setLabel("rent");

        Transaction payment = new Transaction();
        payment.addInput(Sha256Hash.wrap("3333333333333333333333333333333333333333333333333333333333333333"), 0, new Script(new byte[0]));
        payment.addOutput(10_000, node.getOutputScript());
        payment.addOutput(20_000, node.getOutputScript());
        payment.addOutput(30_000, node.getOutputScript());
        Sha256Hash hash = payment.getTxId();
        BlockTransaction blockTransaction = new BlockTransaction(hash, 100, null, null, payment);
        blockTransaction.setLabel("rent");
        wallet.updateTransactions(Map.of(hash, blockTransaction));

        BlockTransactionHashIndex fromAddress = new BlockTransactionHashIndex(hash, 100, null, null, 0, 10_000);
        fromAddress.setLabel("rent (received)");
        fromAddress.setStatus(Status.FROZEN);
        BlockTransactionHashIndex entered = new BlockTransactionHashIndex(hash, 100, null, null, 1, 20_000);
        entered.setLabel("deposit (received)");
        BlockTransactionHashIndex otherSuffix = new BlockTransactionHashIndex(hash, 100, null, null, 2, 30_000);
        otherSuffix.setLabel("rent (input)");
        node.updateTransactionOutputs(wallet, Set.of(fromAddress, entered, otherSuffix));

        node.updateTransactionOutputs(wallet, Collections.emptySet());
        Assertions.assertEquals(Map.of(hash + ":0", "FROZEN", hash + "<1", "deposit (received)", hash + "<2", "rent (input)"), wallet.getDetachedLabels());

        //The same labels are kept where the history is cleared, and that of the transaction only where it is not the label of an address it pays
        BlockTransactionHashIndex returnedFromAddress = new BlockTransactionHashIndex(hash, 100, null, null, 0, 10_000);
        returnedFromAddress.setLabel("rent (received)");
        BlockTransactionHashIndex returnedEntered = new BlockTransactionHashIndex(hash, 100, null, null, 1, 20_000);
        node.updateTransactionOutputs(wallet, Set.of(returnedFromAddress, returnedEntered));
        Assertions.assertEquals(Status.FROZEN, returnedFromAddress.getStatus());
        Assertions.assertEquals("deposit (received)", returnedEntered.getLabel());

        wallet.clearHistory();
        Assertions.assertEquals(Map.of(hash + ":0", "FROZEN", hash + "<1", "deposit (received)", hash + "<2", "rent (input)"), wallet.getDetachedLabels());

        blockTransaction.setLabel("landlord");
        wallet.updateTransactions(Map.of(hash, blockTransaction));
        node.updateTransactionOutputs(wallet, Set.of(new BlockTransactionHashIndex(hash, 100, null, null, 0, 10_000)));
        wallet.clearHistory();
        Assertions.assertEquals("landlord", wallet.getDetachedLabels().get(hash.toString()));

        //Labels stored for a transaction that is no longer held are those not taken from the address it pays
        Sha256Hash other = Sha256Hash.wrap("5555555555555555555555555555555555555555555555555555555555555555");
        Map<String, String> stored = new java.util.HashMap<>(Map.of(hash + "<0", "rent (change)", hash + "<1", "deposit (change)", hash + ">0", "rent (sent)",
                other + "<0", "rent (received)"));
        blockTransaction.setLabel("rent");
        Assertions.assertTrue(wallet.detachLabels(Stream.of(blockTransaction), stored));
        Assertions.assertEquals(Map.of(hash + "<1", "deposit (change)", hash + ">0", "rent (sent)", other + "<0", "rent (received)"), stored);
        Assertions.assertFalse(wallet.detachLabels(Stream.of(blockTransaction, new BlockTransaction(other, 0, null, null, null)), stored));

        blockTransaction.setLabel("landlord");
        Assertions.assertTrue(wallet.detachLabels(Stream.of(blockTransaction), stored));
        Assertions.assertEquals("landlord", stored.get(hash.toString()));

        //Nothing is taken to be from an address where the address of one that is labelled was not stored
        Iterator<WalletNode> nodes = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator();
        nodes.next();
        nodes.next().setLabel("savings");
        stored = new java.util.HashMap<>(Map.of(hash + "<0", "rent (change)"));
        blockTransaction.setLabel("rent");
        Assertions.assertTrue(wallet.detachLabels(Stream.of(blockTransaction), stored));
        Assertions.assertEquals(Map.of(hash + "<0", "rent (change)", hash.toString(), "rent"), stored);
    }

    @Test
    public void labelOfTransactionPayingAddressesLabelledDifferentlyIsKept() throws MnemonicException {
        Wallet wallet = getSingleSigWallet();
        Iterator<WalletNode> nodes = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator();
        WalletNode first = nodes.next();
        WalletNode second = nodes.next();
        first.setLabel("customer");
        second.setLabel("payout");
        first.getAddress();
        second.getAddress();

        //The label of the transaction is that of the second address it pays, where it would be given that of the first on returning
        Transaction payment = new Transaction();
        payment.addInput(Sha256Hash.wrap("4444444444444444444444444444444444444444444444444444444444444444"), 0, new Script(new byte[0]));
        payment.addOutput(10_000, first.getOutputScript());
        payment.addOutput(20_000, second.getOutputScript());
        Sha256Hash hash = payment.getTxId();
        for(int height : new int[] {0, 100}) {
            BlockTransaction blockTransaction = new BlockTransaction(hash, height, null, null, payment);
            blockTransaction.setLabel("payout");
            wallet.updateTransactions(Map.of(hash, blockTransaction));
            first.updateTransactionOutputs(wallet, Set.of(new BlockTransactionHashIndex(hash, height, null, null, 0, 10_000)));
            second.updateTransactionOutputs(wallet, Set.of(new BlockTransactionHashIndex(hash, height, null, null, 1, 20_000)));

            if(height == 0) {
                first.updateTransactionOutputs(wallet, Collections.emptySet());
                second.updateTransactionOutputs(wallet, Collections.emptySet());
                Assertions.assertEquals(Set.of(hash), wallet.removeUnusedTransactions().keySet());
            } else {
                wallet.clearHistory();
            }
            Assertions.assertEquals(Map.of(hash.toString(), "payout"), wallet.getDetachedLabels(), "Height " + height);
            wallet.getDetachedLabels().clear();
        }

        //It is not kept where every labelled address it pays has its label
        first.setLabel("payout");
        BlockTransaction blockTransaction = new BlockTransaction(hash, 0, null, null, payment);
        blockTransaction.setLabel("payout");
        wallet.updateTransactions(Map.of(hash, blockTransaction));
        Assertions.assertEquals(Set.of(hash), wallet.removeUnusedTransactions().keySet());
        Assertions.assertEquals(Map.of(), wallet.getDetachedLabels());
    }

    @Test
    public void removesUnconfirmedTransactionsNoOutputRefersTo() throws MnemonicException {
        Wallet wallet = getSingleSigWallet();
        WalletNode node = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();
        node.setLabel("rent");

        Map<String, BlockTransaction> blockTransactions = new java.util.HashMap<>();
        for(String name : List.of("paying", "spending", "confirmed", "unused", "labelled", "fromAddress")) {
            Transaction transaction = new Transaction();
            transaction.addInput(Sha256Hash.wrap("3333333333333333333333333333333333333333333333333333333333333333"), blockTransactions.size(), new Script(new byte[0]));
            transaction.addOutput(10_000, node.getOutputScript());
            blockTransactions.put(name, new BlockTransaction(transaction.getTxId(), name.equals("confirmed") ? 100 : 0, null, null, transaction));
            wallet.updateTransactions(Map.of(transaction.getTxId(), blockTransactions.get(name)));
        }

        blockTransactions.get("labelled").setLabel("deposit");
        blockTransactions.get("fromAddress").setLabel("rent");
        BlockTransactionHashIndex spentBy = new BlockTransactionHashIndex(blockTransactions.get("spending").getHash(), 0, null, null, 0, 10_000);
        node.updateTransactionOutputs(wallet, Set.of(new BlockTransactionHashIndex(blockTransactions.get("paying").getHash(), 0, null, null, 0, 10_000, spentBy)));

        Map<Sha256Hash, BlockTransaction> removed = wallet.removeUnusedTransactions();
        Assertions.assertEquals(Set.of(blockTransactions.get("unused").getHash(), blockTransactions.get("labelled").getHash(), blockTransactions.get("fromAddress").getHash()),
                removed.keySet());
        Assertions.assertEquals(Set.of(blockTransactions.get("paying").getHash(), blockTransactions.get("spending").getHash(), blockTransactions.get("confirmed").getHash()),
                wallet.getTransactions().keySet());
        Assertions.assertEquals(Map.of(blockTransactions.get("labelled").getHashAsString(), "deposit"), wallet.getDetachedLabels());
        Assertions.assertTrue(wallet.removeUnusedTransactions().isEmpty());

        //A transaction removed takes its label again should it return
        BlockTransaction returned = new BlockTransaction(blockTransactions.get("labelled").getHash(), 0, null, null, blockTransactions.get("labelled").getTransaction());
        wallet.updateTransactions(Map.of(returned.getHash(), returned));
        Assertions.assertEquals("deposit", returned.getLabel());

        //An output of a purpose node is referred to as any other is
        wallet.getNode(KeyPurpose.RECEIVE).getTransactionOutputs().add(new BlockTransactionHashIndex(returned.getHash(), 0, null, null, 0, 10_000));
        Assertions.assertTrue(wallet.removeUnusedTransactions().isEmpty());
        Assertions.assertTrue(wallet.getTransactions().containsKey(returned.getHash()));
    }

    @Test
    public void outputsOfTransactionsNotHeldAreNotFromWallet() throws MnemonicException {
        Wallet wallet = getSingleSigWallet();
        WalletNode node = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();

        Sha256Hash fundingTxid = Sha256Hash.wrap("1111111111111111111111111111111111111111111111111111111111111111");
        Transaction payment = new Transaction();
        payment.addInput(fundingTxid, 0, new Script(new byte[0]));
        payment.addOutput(10_000, node.getOutputScript());

        Transaction spend = new Transaction();
        spend.addInput(payment.getTxId(), 0, new Script(new byte[0]));
        spend.addOutput(9_000, node.getOutputScript());

        //Spends an output the payment does not have
        Transaction otherSpend = new Transaction();
        otherSpend.addInput(payment.getTxId(), 1, new Script(new byte[0]));
        otherSpend.addOutput(8_000, node.getOutputScript());

        wallet.updateTransactions(Map.of(payment.getTxId(), new BlockTransaction(payment.getTxId(), 100, null, null, payment),
                spend.getTxId(), new BlockTransaction(spend.getTxId(), 100, null, null, spend),
                otherSpend.getTxId(), new BlockTransaction(otherSpend.getTxId(), 100, null, null, otherSpend)));
        BlockTransactionHashIndex spentBy = new BlockTransactionHashIndex(spend.getTxId(), 100, null, null, 0, 10_000);
        BlockTransactionHashIndex paymentTxo = new BlockTransactionHashIndex(payment.getTxId(), 100, null, null, 0, 10_000, spentBy);
        BlockTransactionHashIndex spendUtxo = new BlockTransactionHashIndex(spend.getTxId(), 100, null, null, 0, 9_000);
        BlockTransactionHashIndex otherSpendUtxo = new BlockTransactionHashIndex(otherSpend.getTxId(), 100, null, null, 0, 8_000);
        node.updateTransactionOutputs(wallet, Set.of(paymentTxo, spendUtxo, otherSpendUtxo));

        Assertions.assertTrue(wallet.allInputsFromWallet(spend.getTxId()));
        Assertions.assertFalse(wallet.allInputsFromWallet(payment.getTxId()));
        Assertions.assertFalse(wallet.allInputsFromWallet(otherSpend.getTxId()));

        List<OutputGroup> outputGroups = wallet.getGroupedUtxos(List.of(new SpentTxoFilter()), 1.0d, 1.0d, false);
        Assertions.assertEquals(2, outputGroups.size());
        Assertions.assertTrue(outputGroups.stream().filter(group -> group.getUtxos().contains(spendUtxo)).findFirst().orElseThrow().isAllInputsFromWallet());
        Assertions.assertFalse(outputGroups.stream().filter(group -> group.getUtxos().contains(otherSpendUtxo)).findFirst().orElseThrow().isAllInputsFromWallet());

        long maxSpendable = wallet.getMaxSpendable(List.of(node.getAddress()), 1.0d, wallet.getSpendableUtxos());
        Assertions.assertTrue(maxSpendable > 16_000 && maxSpendable < 17_000);

        //The wallet holds neither the transaction funding the payment, nor that of a further output
        wallet.updateTransactions(Map.of(fundingTxid, new BlockTransaction(fundingTxid, 100, null, null, null)));
        BlockTransactionHashIndex fundingUtxo = new BlockTransactionHashIndex(fundingTxid, 100, null, null, 1, 7_000);
        node.updateTransactionOutputs(wallet, Set.of(paymentTxo, spendUtxo, otherSpendUtxo, fundingUtxo));

        Assertions.assertFalse(wallet.allInputsFromWallet(payment.getTxId()));
        Assertions.assertFalse(wallet.allInputsFromWallet(fundingTxid));

        outputGroups = wallet.getGroupedUtxos(List.of(new SpentTxoFilter()), 1.0d, 1.0d, false);
        Assertions.assertEquals(3, outputGroups.size());
        Assertions.assertTrue(outputGroups.stream().filter(group -> group.getUtxos().contains(spendUtxo)).findFirst().orElseThrow().isAllInputsFromWallet());
        Assertions.assertFalse(outputGroups.stream().filter(group -> group.getUtxos().contains(fundingUtxo)).findFirst().orElseThrow().isAllInputsFromWallet());
        Assertions.assertEquals(maxSpendable, wallet.getMaxSpendable(List.of(node.getAddress()), 1.0d, wallet.getSpendableUtxos()));
    }

    @Test
    public void replacedTransactionDescendantOutputsAreNotSpendable() throws MnemonicException {
        Wallet wallet = getSingleSigWallet();
        WalletNode node = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();

        Transaction funding = new Transaction();
        funding.addInput(Sha256Hash.wrap("1111111111111111111111111111111111111111111111111111111111111111"), 0, new Script(new byte[0]));
        funding.addOutput(50_000, node.getOutputScript());
        funding.addOutput(20_000, node.getOutputScript());

        Transaction replaced = new Transaction();
        replaced.addInput(funding.getTxId(), 0, new Script(new byte[0]));
        replaced.addOutput(40_000, node.getOutputScript());

        Transaction child = new Transaction();
        child.addInput(replaced.getTxId(), 0, new Script(new byte[0]));
        child.addOutput(30_000, node.getOutputScript());

        Transaction grandchild = new Transaction();
        grandchild.addInput(child.getTxId(), 0, new Script(new byte[0]));
        grandchild.addOutput(25_000, node.getOutputScript());

        wallet.updateTransactions(Map.of(funding.getTxId(), new BlockTransaction(funding.getTxId(), 100, null, null, funding),
                replaced.getTxId(), new BlockTransaction(replaced.getTxId(), 0, null, null, replaced),
                child.getTxId(), new BlockTransaction(child.getTxId(), 0, null, null, child),
                grandchild.getTxId(), new BlockTransaction(grandchild.getTxId(), 0, null, null, grandchild)));
        BlockTransactionHashIndex replacedInput = new BlockTransactionHashIndex(funding.getTxId(), 100, null, null, 0, 50_000,
                new BlockTransactionHashIndex(replaced.getTxId(), 0, null, null, 0, 50_000));
        BlockTransactionHashIndex otherUtxo = new BlockTransactionHashIndex(funding.getTxId(), 100, null, null, 1, 20_000);
        BlockTransactionHashIndex replacedOutput = new BlockTransactionHashIndex(replaced.getTxId(), 0, null, null, 0, 40_000,
                new BlockTransactionHashIndex(child.getTxId(), 0, null, null, 0, 40_000));
        BlockTransactionHashIndex childOutput = new BlockTransactionHashIndex(child.getTxId(), 0, null, null, 0, 30_000,
                new BlockTransactionHashIndex(grandchild.getTxId(), 0, null, null, 0, 30_000));
        BlockTransactionHashIndex grandchildUtxo = new BlockTransactionHashIndex(grandchild.getTxId(), 0, null, null, 0, 25_000);
        node.updateTransactionOutputs(wallet, Set.of(replacedInput, otherUtxo, replacedOutput, childOutput, grandchildUtxo));

        Set<Sha256Hash> descendantTxids = wallet.getUnconfirmedDescendantTxids(replaced.getTxId());
        Assertions.assertEquals(Set.of(child.getTxId(), grandchild.getTxId()), descendantTxids);
        Assertions.assertTrue(wallet.getUnconfirmedDescendantTxids(grandchild.getTxId()).isEmpty());

        Assertions.assertEquals(Set.of(replacedInput, otherUtxo, grandchildUtxo), wallet.getWalletTxos(List.of(new SpentTxoFilter(replaced.getTxId()))).keySet());
        Assertions.assertEquals(Set.of(replacedInput, otherUtxo), wallet.getWalletTxos(List.of(new SpentTxoFilter(replaced.getTxId(), descendantTxids))).keySet());
    }

    @Test
    public void replacedTransactionDescendantsThroughAnotherOutputAreNotSpendable() throws MnemonicException {
        Wallet wallet = getSingleSigWallet();
        WalletNode node = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();
        Script otherScript = ScriptType.P2WPKH.getOutputScript(new byte[20]);

        Transaction funding = new Transaction();
        funding.addInput(Sha256Hash.wrap("1111111111111111111111111111111111111111111111111111111111111111"), 0, new Script(new byte[0]));
        funding.addOutput(50_000, node.getOutputScript());

        //The replaced transaction pays another, who spends the payment and pays the wallet in turn
        Transaction replaced = new Transaction();
        replaced.addInput(funding.getTxId(), 0, new Script(new byte[0]));
        replaced.addOutput(40_000, otherScript);

        Transaction child = new Transaction();
        child.addInput(replaced.getTxId(), 0, new Script(new byte[0]));
        child.addOutput(30_000, node.getOutputScript());

        wallet.updateTransactions(Map.of(funding.getTxId(), new BlockTransaction(funding.getTxId(), 100, null, null, funding),
                replaced.getTxId(), new BlockTransaction(replaced.getTxId(), 0, null, null, replaced),
                child.getTxId(), new BlockTransaction(child.getTxId(), 0, null, null, child)));
        BlockTransactionHashIndex replacedInput = new BlockTransactionHashIndex(funding.getTxId(), 100, null, null, 0, 50_000,
                new BlockTransactionHashIndex(replaced.getTxId(), 0, null, null, 0, 50_000));
        BlockTransactionHashIndex childUtxo = new BlockTransactionHashIndex(child.getTxId(), 0, null, null, 0, 30_000);
        node.updateTransactionOutputs(wallet, Set.of(replacedInput, childUtxo));

        Set<Sha256Hash> descendantTxids = wallet.getUnconfirmedDescendantTxids(replaced.getTxId());
        Assertions.assertEquals(Set.of(child.getTxId()), descendantTxids);
        Assertions.assertEquals(Set.of(replacedInput), wallet.getWalletTxos(List.of(new SpentTxoFilter(replaced.getTxId(), descendantTxids))).keySet());
    }

    @Test
    public void walletTxoMatchesInputsAndOutputsByOutpoint() throws MnemonicException {
        DeterministicSeed seed = new DeterministicSeed("absent essay fox snake vast pumpkin height crouch silent bulb excuse razor", "", 0, DeterministicSeed.Type.BIP39);
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_HD);
        wallet.setScriptType(ScriptType.P2WPKH);
        wallet.getKeystores().add(Keystore.fromSeed(seed, PolicyType.SINGLE_HD, wallet.getScriptType().getDefaultDerivation()));
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_HD, ScriptType.P2WPKH, wallet.getKeystores(), 1));
        WalletNode receiveNode = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();
        WalletNode changeNode = wallet.getNode(KeyPurpose.CHANGE).getChildren().iterator().next();

        Transaction funding = new Transaction();
        funding.addOutput(10_000, receiveNode.getOutputScript());
        funding.addOutput(20_000, changeNode.getOutputScript());
        funding.addOutput(30_000, receiveNode.getOutputScript());
        Sha256Hash fundingTxid = funding.getTxId();

        Sha256Hash spendHash = Sha256Hash.wrap("2222222222222222222222222222222222222222222222222222222222222222");
        BlockTransactionHashIndex spentBy = new BlockTransactionHashIndex(spendHash, 0, null, null, 0, 10_000);
        receiveNode.updateTransactionOutputs(wallet, Set.of(new BlockTransactionHashIndex(fundingTxid, 100, null, null, 0, 10_000, spentBy)));
        changeNode.updateTransactionOutputs(wallet, Set.of(new BlockTransactionHashIndex(fundingTxid, 100, null, null, 1, 20_000)));

        //The third output pays to a wallet address but is not recorded as a wallet txo
        Assertions.assertTrue(wallet.isWalletTxo(funding.getOutputs().get(0)));
        Assertions.assertTrue(wallet.isWalletTxo(funding.getOutputs().get(1)));
        Assertions.assertFalse(wallet.isWalletTxo(funding.getOutputs().get(2)));

        Transaction spending = new Transaction();
        Script emptyScript = new Script(new byte[0]);
        Assertions.assertTrue(wallet.isWalletTxo(spending.addInput(fundingTxid, 0, emptyScript)));
        Assertions.assertTrue(wallet.isWalletTxo(spending.addInput(fundingTxid, 1, emptyScript)));
        Assertions.assertFalse(wallet.isWalletTxo(spending.addInput(fundingTxid, 2, emptyScript)));
        Assertions.assertFalse(wallet.isWalletTxo(spending.addInput(spendHash, 0, emptyScript)));
    }

    @Test
    public void walletTxoIncludesNestedChildWalletsOnly() throws MnemonicException, InvalidPaymentCodeException {
        DeterministicSeed seed = new DeterministicSeed("absent essay fox snake vast pumpkin height crouch silent bulb excuse razor", "", 0, DeterministicSeed.Type.BIP39);
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_HD);
        wallet.setScriptType(ScriptType.P2WPKH);
        wallet.getKeystores().add(Keystore.fromSeed(seed, PolicyType.SINGLE_HD, wallet.getScriptType().getDefaultDerivation()));
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_HD, ScriptType.P2WPKH, wallet.getKeystores(), 1));

        PaymentCode externalPaymentCode = new PaymentCode("PM8TJS2JxQ5ztXUpBBRnpTbcUXbUHy2T1abfrb3KkAAtMEGNbey4oumH7Hc578WgQJhPjBxteQ5GHHToTYHE3A1w6p7tU6KSoFmWBVbFGjKPisZDbP97");
        Wallet nestedWallet = wallet.addChildWallet(externalPaymentCode, ScriptType.P2WPKH, "Nested");
        Wallet accountWallet = wallet.addChildWallet(StandardAccount.ACCOUNT_1);
        Assertions.assertTrue(nestedWallet.isNested());
        Assertions.assertFalse(accountWallet.isNested());

        WalletNode nestedNode = nestedWallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();
        WalletNode accountNode = accountWallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();

        Transaction funding = new Transaction();
        funding.addOutput(10_000, nestedNode.getOutputScript());
        funding.addOutput(20_000, accountNode.getOutputScript());
        Sha256Hash fundingTxid = funding.getTxId();
        nestedNode.updateTransactionOutputs(nestedWallet, Set.of(new BlockTransactionHashIndex(fundingTxid, 100, null, null, 0, 10_000)));
        accountNode.updateTransactionOutputs(accountWallet, Set.of(new BlockTransactionHashIndex(fundingTxid, 100, null, null, 1, 20_000)));

        //The outputs of a nested wallet are outputs of its master wallet, those of another account are not
        Assertions.assertTrue(wallet.isWalletTxo(funding.getOutputs().get(0)));
        Assertions.assertFalse(wallet.isWalletTxo(funding.getOutputs().get(1)));
        Assertions.assertTrue(nestedWallet.isWalletTxo(funding.getOutputs().get(0)));
        Assertions.assertTrue(accountWallet.isWalletTxo(funding.getOutputs().get(1)));
        Assertions.assertFalse(accountWallet.isWalletTxo(funding.getOutputs().get(0)));

        Transaction spending = new Transaction();
        Script emptyScript = new Script(new byte[0]);
        Assertions.assertTrue(wallet.isWalletTxo(spending.addInput(fundingTxid, 0, emptyScript)));
        Assertions.assertFalse(wallet.isWalletTxo(spending.addInput(fundingTxid, 1, emptyScript)));
    }

    @Test
    public void encryptTest() throws MnemonicException {
        String words = "absent essay fox snake vast pumpkin height crouch silent bulb excuse razor";
        DeterministicSeed seed = new DeterministicSeed(words, "pp", 0, DeterministicSeed.Type.BIP39);
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_HD);
        wallet.setScriptType(ScriptType.P2PKH);
        Keystore keystore = Keystore.fromSeed(seed, PolicyType.SINGLE_HD, wallet.getScriptType().getDefaultDerivation());
        wallet.getKeystores().add(keystore);
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_HD, ScriptType.P2PKH, wallet.getKeystores(), 1));

        KeyDeriver keyDeriver = new Argon2KeyDeriver();
        Key key = keyDeriver.deriveKey("pass");
        wallet.encrypt(key);

        wallet.decrypt("pass");
    }

    @Test
    public void makeLabelsUnique() {
        Wallet wallet = new Wallet();
        Keystore keystore1 = new Keystore("BIP39");
        wallet.getKeystores().add(keystore1);

        Keystore keystore2 = new Keystore("BIP39 2");
        wallet.getKeystores().add(keystore2);

        Keystore keystore3 = new Keystore("Coldcard");
        wallet.getKeystores().add(keystore3);

        Keystore keystore4 = new Keystore("Coldcard2");
        wallet.getKeystores().add(keystore4);

        Keystore keystore5 = new Keystore("Coldcard -1");
        wallet.getKeystores().add(keystore5);

        Keystore keystore = new Keystore("BIP39");
        wallet.makeLabelsUnique(keystore);
        Assertions.assertEquals("BIP39 3", keystore1.getLabel());
        Assertions.assertEquals("BIP39 4", keystore.getLabel());

        Keystore cckeystore = new Keystore("Coldcard");
        wallet.makeLabelsUnique(cckeystore);
        Assertions.assertEquals("Coldcard 3", keystore3.getLabel());
        Assertions.assertEquals("Coldcard 4", cckeystore.getLabel());

        Keystore eekeystore = new Keystore("Electrum");
        wallet.makeLabelsUnique(cckeystore);
        Assertions.assertEquals("Electrum", eekeystore.getLabel());
        wallet.getKeystores().add(eekeystore);

        Keystore eekeystore2 = new Keystore("Electrum");
        wallet.makeLabelsUnique(eekeystore2);
        Assertions.assertEquals("Electrum 1", eekeystore.getLabel());
        Assertions.assertEquals("Electrum 2", eekeystore2.getLabel());

        Keystore defaultKeystore = new Keystore();
        wallet.getKeystores().add(defaultKeystore);
        Keystore defaultKeystore2 = new Keystore();
        wallet.makeLabelsUnique(defaultKeystore2);
        Assertions.assertEquals("Keystore 2", defaultKeystore2.getLabel());
        wallet.getKeystores().add(defaultKeystore2);
        Keystore defaultKeystore3 = new Keystore();
        wallet.makeLabelsUnique(defaultKeystore3);
        Assertions.assertEquals("Keystore 3", defaultKeystore3.getLabel());
        wallet.getKeystores().add(defaultKeystore3);
        Keystore defaultKeystore4 = new Keystore("Keystore");
        wallet.makeLabelsUnique(defaultKeystore4);
        Assertions.assertEquals("Keystore 4", defaultKeystore4.getLabel());
        wallet.getKeystores().add(defaultKeystore4);
        Keystore defaultKeystore5 = new Keystore("Keystore 3");
        wallet.makeLabelsUnique(defaultKeystore5);
        Assertions.assertEquals("Keystore 3 2", defaultKeystore5.getLabel());
        wallet.getKeystores().add(defaultKeystore5);

        Keystore keystore6 = new Keystore("Coldcard -1");
        wallet.makeLabelsUnique(keystore6);
        Assertions.assertEquals("Coldcard -1 2", keystore6.getLabel());
        wallet.getKeystores().add(keystore6);

        Keystore longKeystore1 = new Keystore("1234567890ABCDEFG");
        wallet.getKeystores().add(longKeystore1);
        Keystore longKeystore2 = new Keystore("1234567890ABCDEFG");
        wallet.makeLabelsUnique(longKeystore2);
        Assertions.assertEquals("1234567890ABCD 1", longKeystore1.getLabel());
        Assertions.assertEquals("1234567890ABCD 2", longKeystore2.getLabel());
    }

    @Test
    public void p2pkhDerivationTest() throws MnemonicException {
        String words = "absent essay fox snake vast pumpkin height crouch silent bulb excuse razor";
        DeterministicSeed seed = new DeterministicSeed(words, "pp", 0, DeterministicSeed.Type.BIP39);
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_HD);
        wallet.setScriptType(ScriptType.P2PKH);
        Keystore keystore = Keystore.fromSeed(seed, PolicyType.SINGLE_HD, wallet.getScriptType().getDefaultDerivation());
        wallet.getKeystores().add(keystore);
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_HD, ScriptType.P2PKH, wallet.getKeystores(), 1));

        WalletNode receive0 = new WalletNode(wallet, KeyPurpose.RECEIVE, 0);
        Assertions.assertEquals("12kTQjuWDp7Uu6PwY6CsS1KLTt3d1DBHZa", receive0.getAddress().toString());
        WalletNode receive1 = new WalletNode(wallet, KeyPurpose.RECEIVE, 1);
        Assertions.assertEquals("1HbQwQCitHQxVtP39isXmUdHx7hQCZovrK", receive1.getAddress().toString());
    }

    @Test
    public void p2shP2wpkhDerivationTest() throws MnemonicException {
        String words = "absent essay fox snake vast pumpkin height crouch silent bulb excuse razor";
        DeterministicSeed seed = new DeterministicSeed(words, "pp", 0, DeterministicSeed.Type.BIP39);
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_HD);
        wallet.setScriptType(ScriptType.P2SH_P2WPKH);
        Keystore keystore = Keystore.fromSeed(seed, PolicyType.SINGLE_HD, wallet.getScriptType().getDefaultDerivation());
        wallet.getKeystores().add(keystore);
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_HD, ScriptType.P2SH_P2WPKH, wallet.getKeystores(), 1));

        WalletNode receive0 = new WalletNode(wallet, KeyPurpose.RECEIVE, 0);
        Assertions.assertEquals("3NZLE4TntsjtcZ5MbrfxwtYo9meBVybVQj", receive0.getAddress().toString());
        WalletNode receive1 = new WalletNode(wallet, KeyPurpose.RECEIVE, 1);
        Assertions.assertEquals("32YBBuRsp8XTeLx4T6BmD2L4nANGaNDkSg", receive1.getAddress().toString());
    }

    @Test
    public void p2wpkhDerivationTest() throws MnemonicException {
        String words = "absent essay fox snake vast pumpkin height crouch silent bulb excuse razor";
        DeterministicSeed seed = new DeterministicSeed(words, "pp", 0, DeterministicSeed.Type.BIP39);
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_HD);
        wallet.setScriptType(ScriptType.P2WPKH);
        Keystore keystore = Keystore.fromSeed(seed, PolicyType.SINGLE_HD, wallet.getScriptType().getDefaultDerivation());
        wallet.getKeystores().add(keystore);
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_HD, ScriptType.P2WPKH, wallet.getKeystores(), 1));

        WalletNode receive0 = new WalletNode(wallet, KeyPurpose.RECEIVE, 0);
        Assertions.assertEquals("bc1quvxdut936uswuxwxrk6nvjmgwxh463r0fjwn55", receive0.getAddress().toString());
        WalletNode receive1 = new WalletNode(wallet, KeyPurpose.RECEIVE, 1);
        Assertions.assertEquals("bc1q95j2862dz7mqpraw6qdjc70gumyu5z7adgq9x9", receive1.getAddress().toString());
    }

    @Test
    public void p2shDerivationTest() throws MnemonicException {
        String words = "absent essay fox snake vast pumpkin height crouch silent bulb excuse razor";
        DeterministicSeed seed = new DeterministicSeed(words, "pp", 0, DeterministicSeed.Type.BIP39);

        String words2 = "chef huge whisper year move obscure post pepper play minute foster lawn";
        DeterministicSeed seed2 = new DeterministicSeed(words2, "", 0, DeterministicSeed.Type.BIP39);

        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.MULTI_HD);
        wallet.setScriptType(ScriptType.P2SH);
        Keystore keystore = Keystore.fromSeed(seed, PolicyType.SINGLE_HD, ScriptType.P2PKH.getDefaultDerivation());
        Assertions.assertEquals("xprv9s21ZrQH143K4G3jeUxf7h93qLeinXNULjjaef1yZFXpoc5D16iHEFkgJ7ThkWzAEBwNNwyJFtrVhJVJRjCc9ew76JrgsVoXT4VYHJBbbSV", keystore.getExtendedMasterPrivateKey().toString());
        Assertions.assertEquals("xpub6DLZWwJhGmq2SwdAytDWhCUrM4MojYSLHhHMZ1sob9UGXnSvgczEL7zV1wtcy9qcH6yduKMp1bPWcSxxSmz6LEpw4xTABLL3XwX5KGzkNqZ", keystore.getExtendedPublicKey().toString());
        wallet.getKeystores().add(keystore);
        Keystore keystore2 = Keystore.fromSeed(seed2, PolicyType.SINGLE_HD, ScriptType.P2PKH.getDefaultDerivation());
        Assertions.assertEquals("xprv9s21ZrQH143K4FNcBwXNXfzVNskpoRS7cf4jQTLrhbPkhhXp8hz4QRXT62HziiHziM3Pxyd2Qx3UQkoRpcDu2BauuJJRdyrduXBJGgjAgFx", keystore2.getExtendedMasterPrivateKey().toString());
        Assertions.assertEquals("xpub6ChqMsFBYpJiJYzcJgEvddHtbZr1mTaE1o4RbhFRBAYVxN8SScGb9kjwkXtM33JKejR16gBZhNbkV14AccetR5u2McnCgTCpDBfa8hee9v8", keystore2.getExtendedPublicKey().toString());
        wallet.getKeystores().add(keystore2);
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.MULTI_HD, ScriptType.P2SH, wallet.getKeystores(), 2));

        WalletNode receive0 = new WalletNode(wallet, KeyPurpose.RECEIVE, 0);
        Assertions.assertEquals("38kq6yz4VcYymTExQPY3gppbz38mtPLveK", receive0.getAddress().toString());
        WalletNode receive1 = new WalletNode(wallet, KeyPurpose.CHANGE, 1);
        Assertions.assertEquals("3EdKaNsnjBTBggWcSMRyVju6GbHWy68mAH", receive1.getAddress().toString());
    }

    @Test
    public void p2shP2wshDerivationTest() throws MnemonicException {
        String words = "absent essay fox snake vast pumpkin height crouch silent bulb excuse razor";
        DeterministicSeed seed = new DeterministicSeed(words, "pp", 0, DeterministicSeed.Type.BIP39);

        String words2 = "chef huge whisper year move obscure post pepper play minute foster lawn";
        DeterministicSeed seed2 = new DeterministicSeed(words2, "", 0, DeterministicSeed.Type.BIP39);

        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.MULTI_HD);
        wallet.setScriptType(ScriptType.P2SH_P2WSH);
        Keystore keystore = Keystore.fromSeed(seed, PolicyType.SINGLE_HD, ScriptType.P2PKH.getDefaultDerivation());
        Assertions.assertEquals("xprv9s21ZrQH143K4G3jeUxf7h93qLeinXNULjjaef1yZFXpoc5D16iHEFkgJ7ThkWzAEBwNNwyJFtrVhJVJRjCc9ew76JrgsVoXT4VYHJBbbSV", keystore.getExtendedMasterPrivateKey().toString());
        Assertions.assertEquals("xpub6DLZWwJhGmq2SwdAytDWhCUrM4MojYSLHhHMZ1sob9UGXnSvgczEL7zV1wtcy9qcH6yduKMp1bPWcSxxSmz6LEpw4xTABLL3XwX5KGzkNqZ", keystore.getExtendedPublicKey().toString());
        wallet.getKeystores().add(keystore);
        Keystore keystore2 = Keystore.fromSeed(seed2, PolicyType.SINGLE_HD, ScriptType.P2PKH.getDefaultDerivation());
        Assertions.assertEquals("xprv9s21ZrQH143K4FNcBwXNXfzVNskpoRS7cf4jQTLrhbPkhhXp8hz4QRXT62HziiHziM3Pxyd2Qx3UQkoRpcDu2BauuJJRdyrduXBJGgjAgFx", keystore2.getExtendedMasterPrivateKey().toString());
        Assertions.assertEquals("xpub6ChqMsFBYpJiJYzcJgEvddHtbZr1mTaE1o4RbhFRBAYVxN8SScGb9kjwkXtM33JKejR16gBZhNbkV14AccetR5u2McnCgTCpDBfa8hee9v8", keystore2.getExtendedPublicKey().toString());
        wallet.getKeystores().add(keystore2);
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.MULTI_HD, ScriptType.P2SH_P2WSH, wallet.getKeystores(), 2));

        WalletNode receive0 = new WalletNode(wallet, KeyPurpose.RECEIVE, 0);
        Assertions.assertEquals("3Mw8xqAHh8g3eBvh7q1UEUmoexqdXDK9Tf", receive0.getAddress().toString());
        WalletNode receive1 = new WalletNode(wallet, KeyPurpose.CHANGE, 1);
        Assertions.assertEquals("35dFo1ivJ8jyHpyf42MWvnYf5LBU8Siren", receive1.getAddress().toString());
    }

    @Test
    public void p2wshDerivationTest() throws MnemonicException {
        String words = "absent essay fox snake vast pumpkin height crouch silent bulb excuse razor";
        DeterministicSeed seed = new DeterministicSeed(words, "pp", 0, DeterministicSeed.Type.BIP39);

        String words2 = "chef huge whisper year move obscure post pepper play minute foster lawn";
        DeterministicSeed seed2 = new DeterministicSeed(words2, "", 0, DeterministicSeed.Type.BIP39);

        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.MULTI_HD);
        wallet.setScriptType(ScriptType.P2WSH);
        Keystore keystore = Keystore.fromSeed(seed, PolicyType.SINGLE_HD, ScriptType.P2PKH.getDefaultDerivation());
        Assertions.assertEquals("xprv9s21ZrQH143K4G3jeUxf7h93qLeinXNULjjaef1yZFXpoc5D16iHEFkgJ7ThkWzAEBwNNwyJFtrVhJVJRjCc9ew76JrgsVoXT4VYHJBbbSV", keystore.getExtendedMasterPrivateKey().toString());
        Assertions.assertEquals("xpub6DLZWwJhGmq2SwdAytDWhCUrM4MojYSLHhHMZ1sob9UGXnSvgczEL7zV1wtcy9qcH6yduKMp1bPWcSxxSmz6LEpw4xTABLL3XwX5KGzkNqZ", keystore.getExtendedPublicKey().toString());
        wallet.getKeystores().add(keystore);
        Keystore keystore2 = Keystore.fromSeed(seed2, PolicyType.SINGLE_HD, ScriptType.P2PKH.getDefaultDerivation());
        Assertions.assertEquals("xprv9s21ZrQH143K4FNcBwXNXfzVNskpoRS7cf4jQTLrhbPkhhXp8hz4QRXT62HziiHziM3Pxyd2Qx3UQkoRpcDu2BauuJJRdyrduXBJGgjAgFx", keystore2.getExtendedMasterPrivateKey().toString());
        Assertions.assertEquals("xpub6ChqMsFBYpJiJYzcJgEvddHtbZr1mTaE1o4RbhFRBAYVxN8SScGb9kjwkXtM33JKejR16gBZhNbkV14AccetR5u2McnCgTCpDBfa8hee9v8", keystore2.getExtendedPublicKey().toString());
        wallet.getKeystores().add(keystore2);
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.MULTI_HD, ScriptType.P2WSH, wallet.getKeystores(), 2));

        WalletNode receive0 = new WalletNode(wallet, KeyPurpose.RECEIVE, 0);
        Assertions.assertEquals("bc1q20e4vm656h5lvmngz9ztz6hjzftvh39yzngqhuqzk8qzj7tqnzaqgclrwc", receive0.getAddress().toString());
        WalletNode receive1 = new WalletNode(wallet, KeyPurpose.CHANGE, 1);
        Assertions.assertEquals("bc1q2epdx7dplwaas2jucfrzmxm8350rqh68hs6vqreysku80ye44mfqla85f2", receive1.getAddress().toString());
    }

    @Test
    public void testHighDerivationPath() {
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_HD);
        wallet.setScriptType(ScriptType.P2WPKH);
        Keystore keystore = new Keystore();
        keystore.setKeyDerivation(new KeyDerivation("ffffffff", "m/84'/0'/2147483646'"));
        ExtendedKey extendedKey = ExtendedKey.fromDescriptor("ypub6WxQGZTrBdeYSD6ZnSxopCGnuS7dhbqc72S3sbjdFjxf8eBR3EJDB3iDMhny2tKogZnpaJcjoHC6zF5Cz1jSMrFFR1wrqfA1MFsWP3ACotd");
        keystore.setExtendedPublicKey(extendedKey);
        wallet.getKeystores().add(keystore);

        List<ChildNumber> derivation = List.of(keystore.getExtendedPublicKey().getKeyChildNumber(), new ChildNumber(0));
        Assertions.assertEquals("027ecc656f4b91b92881b6f07cf876cd2e42b20df7acc4df54fc3315fbb2d13e1c", Utils.bytesToHex(extendedKey.getKey(derivation).getPubKey()));

        WalletNode receive0 = new WalletNode(wallet, KeyPurpose.RECEIVE, 0);
        Assertions.assertEquals("bc1qarzeu6ncapyvjzdeayjq8vnzp6uvcn4eaeuuqq", receive0.getAddress().toString());
    }

    @Test
    public void testWalletNodeTweakCopy() {
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_SP);
        wallet.setScriptType(ScriptType.P2TR);

        WalletNode node = new WalletNode(wallet, "m/0");
        byte[] tweak = Utils.hexToBytes("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2");
        node.setSilentPaymentTweak(tweak);

        WalletNode copy = node.copy(wallet);
        Assertions.assertArrayEquals(tweak, copy.getSilentPaymentTweak());
    }

    @Test
    public void testKeystoreGetPubKeyWithSpTweak() {
        ECKey scanKey = ECKey.fromPrivate(Utils.hexToBytes("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"));
        ECKey spendKey = ECKey.fromPrivate(Utils.hexToBytes("b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3"));
        SilentPaymentScanAddress spAddr = new SilentPaymentScanAddress(scanKey, ECKey.fromPublicOnly(spendKey));

        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_SP);
        wallet.setScriptType(ScriptType.P2TR);
        Keystore keystore = new Keystore();
        keystore.setSilentPaymentScanAddress(spAddr);
        keystore.setKeyDerivation(new KeyDerivation("deadbeef", "m/352'/0'/0'"));
        wallet.getKeystores().add(keystore);

        byte[] tweak = Utils.hexToBytes("c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4");
        WalletNode node = new WalletNode(wallet, "m/0");
        node.setSilentPaymentTweak(tweak);

        // Compute expected: B_spend + tweak*G
        ECKey tweakPoint = ECKey.fromPublicOnly(ECKey.fromPrivate(tweak));
        ECKey expectedOutputKey = ECKey.fromPublicOnly(spendKey).add(tweakPoint, true);

        ECKey result = keystore.getPubKey(node);
        Assertions.assertArrayEquals(expectedOutputKey.getPubKey(), result.getPubKey());
    }

    @Test
    public void testWalletGetAddressForSp() {
        ECKey scanKey = ECKey.fromPrivate(Utils.hexToBytes("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"));
        ECKey spendKey = ECKey.fromPrivate(Utils.hexToBytes("b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3"));
        SilentPaymentScanAddress spAddr = new SilentPaymentScanAddress(scanKey, ECKey.fromPublicOnly(spendKey));

        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_SP);
        wallet.setScriptType(ScriptType.P2TR);
        Keystore keystore = new Keystore();
        keystore.setSilentPaymentScanAddress(spAddr);
        keystore.setKeyDerivation(new KeyDerivation("deadbeef", "m/352'/0'/0'"));
        wallet.getKeystores().add(keystore);
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_SP, ScriptType.P2TR, wallet.getKeystores(), 1));

        byte[] tweak = Utils.hexToBytes("c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4");
        WalletNode node = new WalletNode(wallet, "m/0");
        node.setSilentPaymentTweak(tweak);

        // Compute expected address: P2TR address from x-coord of (B_spend + tweak*G)
        ECKey tweakPoint = ECKey.fromPublicOnly(ECKey.fromPrivate(tweak));
        ECKey outputKey = ECKey.fromPublicOnly(spendKey).add(tweakPoint, true);
        Address expectedAddress = ScriptType.P2TR.getAddress(outputKey.getPubKeyXCoord());

        Address result = wallet.getAddress(node);
        Assertions.assertEquals(expectedAddress, result);
    }

    @Test
    public void testFillToIndexNoOpForSp() {
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_SP);
        wallet.setScriptType(ScriptType.P2TR);

        WalletNode purposeNode = wallet.getNode(KeyPurpose.RECEIVE);
        Assertions.assertTrue(purposeNode.getChildren().isEmpty());
        Assertions.assertTrue(purposeNode.fillToIndex(10).isEmpty());
        Assertions.assertTrue(purposeNode.getChildren().isEmpty());
    }

    @Test
    public void testAddSilentPaymentChildSetsTweak() {
        Wallet wallet = buildValidSpWallet();
        WalletNode purposeNode = wallet.getNode(KeyPurpose.RECEIVE);

        byte[] tweak = Utils.hexToBytes("c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4");
        WalletNode addressNode = purposeNode.addSilentPaymentChild(wallet, 0, tweak);

        Assertions.assertArrayEquals(tweak, addressNode.getSilentPaymentTweak());
        Assertions.assertEquals(1, purposeNode.getChildren().size());
        Assertions.assertNotNull(wallet.getAddress(addressNode));
    }

    @Test
    public void testAddSilentPaymentChildReturnsNullOnDuplicateIndex() {
        Wallet wallet = buildValidSpWallet();
        WalletNode purposeNode = wallet.getNode(KeyPurpose.RECEIVE);

        byte[] firstTweak = Utils.hexToBytes("c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4");
        byte[] secondTweak = Utils.hexToBytes("d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5");

        WalletNode first = purposeNode.addSilentPaymentChild(wallet, 0, firstTweak);
        WalletNode duplicate = purposeNode.addSilentPaymentChild(wallet, 0, secondTweak);

        Assertions.assertNull(duplicate);
        Assertions.assertEquals(1, purposeNode.getChildren().size());
        Assertions.assertArrayEquals(firstTweak, first.getSilentPaymentTweak());
    }

    @Test
    public void testAddSilentPaymentChildAttachesDetachedLabel() {
        Wallet wallet = buildValidSpWallet();
        WalletNode purposeNode = wallet.getNode(KeyPurpose.RECEIVE);

        byte[] tweak = Utils.hexToBytes("c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4");

        // Pre-compute the address the new node will resolve to and stash a detached label for it
        WalletNode probe = new WalletNode(wallet, KeyPurpose.RECEIVE, 0);
        probe.setSilentPaymentTweak(tweak);
        String expectedAddress = wallet.getAddress(probe).toString();
        wallet.getDetachedLabels().put(expectedAddress, "Restored label");

        WalletNode addressNode = purposeNode.addSilentPaymentChild(wallet, 0, tweak);

        Assertions.assertEquals("Restored label", addressNode.getLabel());
        Assertions.assertFalse(wallet.getDetachedLabels().containsKey(expectedAddress));
    }

    @Test
    public void testRequiredGapLimitNullForSp() {
        Wallet wallet = buildValidSpWallet();
        Assertions.assertNull(wallet.getRequiredGapLimit(null));
    }

    @Test
    public void maxCosignersP2shTest() throws MnemonicException, InvalidWalletException {
        //A 15 cosigner P2SH redeem script is 513 bytes and spendable, so it must keep working
        Wallet wallet = buildMultisigWallet(ScriptType.P2SH, 15);
        wallet.checkWallet();
        WalletNode receive0 = new WalletNode(wallet, KeyPurpose.RECEIVE, 0);
        Assertions.assertEquals(513, ScriptType.MULTISIG.getOutputScript(2, receive0.getPubKeys()).getProgram().length);
        Assertions.assertNotNull(receive0.getAddress());

        //A 16 cosigner P2SH redeem script is 547 bytes, which exceeds the 520 byte maximum script element size and is unspendable
        Wallet oversize = buildMultisigWallet(ScriptType.P2SH, 16);
        InvalidWalletException e = Assertions.assertThrows(InvalidWalletException.class, oversize::checkWallet);
        Assertions.assertTrue(e.getMessage().contains("maximum of 15 cosigners"));
        Assertions.assertFalse(oversize.isValid());

        //Anything bypassing wallet validation must still be rejected when the address or output script is derived
        Script oversizeRedeemScript = ScriptType.MULTISIG.getOutputScript(2, new WalletNode(oversize, KeyPurpose.RECEIVE, 0).getPubKeys());
        Assertions.assertEquals(547, oversizeRedeemScript.getProgram().length);
        Assertions.assertThrows(ProtocolException.class, () -> ScriptType.P2SH.getAddress(oversizeRedeemScript));
        Assertions.assertThrows(ProtocolException.class, () -> ScriptType.P2SH.getOutputScript(oversizeRedeemScript));
    }

    @Test
    public void maxCosignersSegwitTest() throws MnemonicException, InvalidWalletException {
        //The witness script is exempt from the maximum script element size, so 16 cosigners remains valid for both segwit types
        for(ScriptType scriptType : List.of(ScriptType.P2WSH, ScriptType.P2SH_P2WSH)) {
            Wallet wallet = buildMultisigWallet(scriptType, 16);
            wallet.checkWallet();
            Assertions.assertNotNull(new WalletNode(wallet, KeyPurpose.RECEIVE, 0).getAddress());
        }
    }

    @Test
    public void duplicateExtendedKeysTest() throws MnemonicException, InvalidWalletException {
        Wallet wallet = buildMultisigWallet(ScriptType.P2WSH, 3);
        wallet.checkWallet();
        Assertions.assertFalse(wallet.containsDuplicateExtendedKeys());

        Keystore original = wallet.getKeystores().get(1);
        ExtendedKey xpub = original.getExtendedPublicKey();
        Keystore duplicate = new Keystore("Keystore 3");
        duplicate.setSource(KeystoreSource.SW_WATCH);
        duplicate.setWalletModel(WalletModel.SPARROW);
        duplicate.setKeyDerivation(original.getKeyDerivation().copy());
        duplicate.setExtendedPublicKey(new ExtendedKey(xpub.getKey(), new byte[] {1, 2, 3, 4}, xpub.getKeyChildNumber()));
        Assertions.assertNotEquals(xpub.toString(), duplicate.getExtendedPublicKey().toString());
        wallet.getKeystores().set(2, duplicate);

        Assertions.assertTrue(wallet.containsDuplicateExtendedKeys());
        InvalidWalletException e = Assertions.assertThrows(InvalidWalletException.class, wallet::checkWallet);
        Assertions.assertTrue(e.getMessage().contains("duplicate extended public keys"));
    }

    @Test
    public void testMalformedOpReturnDoesNotBreakCoinSelection() {
        Wallet wallet = buildFundedWallet(new Script(List.of(ScriptChunk.fromOpcode(ScriptOpCodes.OP_RETURN), ScriptChunk.fromOpcode(ScriptOpCodes.OP_1))), true);

        List<OutputGroup> outputGroups = wallet.getGroupedUtxos(Collections.emptyList(), 1.0d, 1.0d, false);
        Assertions.assertEquals(1, outputGroups.size());
        Assertions.assertFalse(outputGroups.get(0).isSpendLast());
    }

    @Test
    public void testUnknownFundingTransactionDoesNotBreakCoinSelection() {
        Wallet wallet = buildFundedWallet(new Script(List.of(ScriptChunk.fromOpcode(ScriptOpCodes.OP_RETURN), ScriptChunk.fromData(PaymentCodeTest.getNotificationPayload()))), false);

        List<OutputGroup> outputGroups = wallet.getGroupedUtxos(Collections.emptyList(), 1.0d, 1.0d, false);
        Assertions.assertEquals(1, outputGroups.size());
        Assertions.assertFalse(outputGroups.get(0).isSpendLast());
    }

    @Test
    public void testNotificationChangeIsSpentLast() {
        Wallet wallet = buildFundedWallet(new Script(List.of(ScriptChunk.fromOpcode(ScriptOpCodes.OP_RETURN), ScriptChunk.fromData(PaymentCodeTest.getNotificationPayload()))), true);

        List<OutputGroup> outputGroups = wallet.getGroupedUtxos(Collections.emptyList(), 1.0d, 1.0d, false);
        Assertions.assertEquals(1, outputGroups.size());
        Assertions.assertTrue(outputGroups.get(0).isSpendLast());
    }

    /**
     * Change is not created where nodes would refuse to relay it as dust, whatever the wallet's own inputs cost to spend. Where they cost more than
     * the input that rule assumes, the larger amount still applies.
     */
    @Test
    public void changeDustThresholdIsNeverBelowThatOfRelayingNodes() throws MnemonicException {
        Assertions.assertEquals(546, changeDustThreshold(buildSigningWallet(ScriptType.P2PKH)));
        Assertions.assertEquals(540, changeDustThreshold(buildSigningWallet(ScriptType.P2SH_P2WPKH)));
        Assertions.assertEquals(297, changeDustThreshold(buildSigningWallet(ScriptType.P2WPKH)));
        Assertions.assertEquals(330, changeDustThreshold(buildSigningWallet(ScriptType.P2TR)));
        Assertions.assertEquals(975, changeDustThreshold(buildMultisigWallet(ScriptType.P2SH, 3)));
        Assertions.assertEquals(540, changeDustThreshold(buildMultisigWallet(ScriptType.P2SH_P2WSH, 3)));
        Assertions.assertEquals(441, changeDustThreshold(buildMultisigWallet(ScriptType.P2WSH, 3)));
    }

    private static long changeDustThreshold(Wallet wallet) {
        TransactionOutput changeOutput = new TransactionOutput(new Transaction(), 1L, wallet.getNode(KeyPurpose.CHANGE).getOutputScript());
        return wallet.getDustThreshold(changeOutput, Transaction.DUST_RELAY_TX_FEE);
    }

    @Test
    public void addsAnInputWhereChangeWouldBeDustToRelayingNodes() throws Exception {
        Wallet wallet = buildSigningWallet(ScriptType.P2TR);
        wallet.setStoredBlockHeight(800006);
        wallet.getNode(KeyPurpose.RECEIVE).fillToIndex(1);
        //The selector takes the more recent coin first, which alone pays for change of 320 sats
        long[] values = {10475L, 5000L};
        int[] heights = {800000, 700000};
        for(WalletNode addressNode : wallet.getNode(KeyPurpose.RECEIVE).getChildren().stream().filter(node -> node.getIndex() < values.length).toList()) {
            int index = addressNode.getIndex();
            Transaction funding = new Transaction();
            funding.addInput(Sha256Hash.ZERO_HASH, index, new Script(new byte[0]));
            funding.addOutput(values[index], wallet.getAddress(addressNode));
            wallet.updateTransactions(Map.of(funding.getTxId(), new BlockTransaction(funding.getTxId(), heights[index], new Date(), 0L, funding)));
            addressNode.getTransactionOutputs().add(new BlockTransactionHashIndex(funding.getTxId(), heights[index], new Date(), 0L, 0, values[index]));
        }

        WalletTransaction walletTransaction = createSpendingTransaction(wallet, new Payment(new P2TRAddress(new byte[32]), "payment", 10000L, false), 1.0d);

        Assertions.assertEquals(2, walletTransaction.getTransaction().getInputs().size());
        Assertions.assertEquals(List.of(15475L - 10000L - walletTransaction.getFee()), List.copyOf(walletTransaction.getChangeMap().values()));
    }

    @Test
    public void paysChangeToTheFeeWhereItWouldBeDustAndThereIsNoOtherInput() throws Exception {
        Wallet wallet = buildSigningWallet(ScriptType.P2TR);
        wallet.setStoredBlockHeight(800006);
        fundReceiveNodes(wallet, 10475L);

        //The coin pays for change of 320 sats, and there is no other to add to it
        WalletTransaction walletTransaction = createSpendingTransaction(wallet, new Payment(new P2TRAddress(new byte[32]), "payment", 10000L, false), 1.0d);

        Assertions.assertTrue(walletTransaction.getChangeMap().isEmpty());
        Assertions.assertEquals(List.of(10000L), walletTransaction.getTransaction().getOutputs().stream().map(TransactionOutput::getValue).toList());
        Assertions.assertEquals(475L, walletTransaction.getFee());
    }

    @Test
    public void keepsTwoInputSetsWithoutChangeWhereItWouldBeDust() throws Exception {
        Wallet wallet = buildSigningWallet(ScriptType.P2WPKH);
        wallet.setStoredBlockHeight(800006);
        wallet.getNode(KeyPurpose.RECEIVE).fillToIndex(1);
        fundReceiveNodes(wallet, 100875L, 100875L);

        //Each set pays for change of 355 sats before the change outputs are added, and of 200 sats after
        List<Payment> payments = List.of(new Payment(new P2WPKHAddress(new byte[20]), "payment", 100000L, false));
        List<UtxoSelector> selectors = List.of(new StonewallUtxoSelector(ScriptType.P2WPKH, wallet.getNoInputsFee(payments, 5.0d)));
        TransactionParameters params = new TransactionParameters(selectors, Collections.emptyList(), payments, Collections.emptyList(), Collections.emptySet(),
                5.0d, 1.0d, 1.0d, null, 800006, false, false, true);
        WalletTransaction walletTransaction = wallet.createWalletTransaction(params);

        Assertions.assertEquals(2, walletTransaction.getTransaction().getInputs().size());
        Assertions.assertEquals(List.of(100000L, 100000L), walletTransaction.getTransaction().getOutputs().stream().map(TransactionOutput::getValue).toList());
        Assertions.assertTrue(walletTransaction.getChangeMap().isEmpty());
        Assertions.assertEquals(1750L, walletTransaction.getFee());
    }

    @Test
    public void keepsTwoInputSetsWithoutChangeAtLessThanTwiceTheFeeWithChange() throws Exception {
        Wallet wallet = buildSigningWallet(ScriptType.P2WPKH);
        wallet.setStoredBlockHeight(800006);
        wallet.getNode(KeyPurpose.RECEIVE).fillToIndex(1);
        fundReceiveNodes(wallet, 100971L, 101120L);

        //One set pays for change of 296 sats once the change outputs are added, and there are no other inputs for any selector to add
        List<Payment> payments = List.of(new Payment(new P2WPKHAddress(new byte[20]), "payment", 100000L, false));
        long noInputsFee = wallet.getNoInputsFee(payments, 5.0d);
        List<UtxoSelector> selectors = List.of(new StonewallUtxoSelector(ScriptType.P2WPKH, noInputsFee), new BnBUtxoSelector(noInputsFee, wallet.getCostOfChange(5.0d, 1.0d)),
                new KnapsackUtxoSelector(noInputsFee));
        TransactionParameters params = new TransactionParameters(selectors, Collections.emptyList(), payments, Collections.emptyList(), Collections.emptySet(),
                5.0d, 1.0d, 1.0d, null, 800006, false, false, true);
        WalletTransaction walletTransaction = wallet.createWalletTransaction(params);

        Assertions.assertEquals(2, walletTransaction.getTransaction().getInputs().size());
        Assertions.assertEquals(List.of(100000L, 100000L), walletTransaction.getTransaction().getOutputs().stream().map(TransactionOutput::getValue).toList());
        Assertions.assertTrue(walletTransaction.getChangeMap().isEmpty());
        Assertions.assertEquals(2091L, walletTransaction.getFee());
    }

    @Test
    public void doesNotPayTheExcessOfTwoInputSetsToTheFee() throws Exception {
        Wallet wallet = buildSigningWallet(ScriptType.P2WPKH);
        wallet.setStoredBlockHeight(800006);
        wallet.getNode(KeyPurpose.RECEIVE).fillToIndex(1);
        fundReceiveNodes(wallet, 200000L, 100560L);

        //One set has far more than the payment needs and the other does not pay for its share of the fee with change, and there are no other inputs
        List<Payment> payments = List.of(new Payment(new P2WPKHAddress(new byte[20]), "payment", 100000L, false));
        List<UtxoSelector> selectors = List.of(new StonewallUtxoSelector(ScriptType.P2WPKH, wallet.getNoInputsFee(payments, 5.0d)));
        TransactionParameters params = new TransactionParameters(selectors, Collections.emptyList(), payments, Collections.emptyList(), Collections.emptySet(),
                5.0d, 1.0d, 1.0d, null, 800006, false, false, true);

        Assertions.assertThrows(InsufficientFundsException.class, () -> wallet.createWalletTransaction(params));
    }

    private static void fundReceiveNodes(Wallet wallet, long... values) {
        for(WalletNode addressNode : wallet.getNode(KeyPurpose.RECEIVE).getChildren().stream().filter(node -> node.getIndex() < values.length).toList()) {
            long value = values[addressNode.getIndex()];
            Transaction funding = new Transaction();
            funding.addInput(Sha256Hash.ZERO_HASH, addressNode.getIndex(), new Script(new byte[0]));
            funding.addOutput(value, wallet.getAddress(addressNode));
            wallet.updateTransactions(Map.of(funding.getTxId(), new BlockTransaction(funding.getTxId(), 800000, new Date(), 0L, funding)));
            addressNode.getTransactionOutputs().add(new BlockTransactionHashIndex(funding.getTxId(), 800000, new Date(), 0L, 0, value));
        }
    }

    private Wallet buildMultisigWallet(ScriptType scriptType, int cosigners) throws MnemonicException {
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.MULTI_HD);
        wallet.setScriptType(scriptType);

        for(int i = 0; i < cosigners; i++) {
            byte[] entropy = Utils.hexToBytes(String.format("%032x", i + 1));
            DeterministicSeed seed = new DeterministicSeed(entropy, "", 0);
            Keystore keystore = Keystore.fromSeed(seed, PolicyType.MULTI_HD, scriptType.getDefaultDerivation());
            keystore.setLabel("Keystore " + (i + 1));
            wallet.getKeystores().add(keystore);
        }

        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.MULTI_HD, scriptType, wallet.getKeystores(), 2));
        return wallet;
    }

    @Test
    public void testSilentPaymentOutputIsSizedForFee() throws InsufficientFundsException {
        Wallet wallet = buildSpendingWallet();
        SilentPaymentAddress spAddress = buildValidSpWallet().getSilentPaymentScanAddress().getSilentPaymentAddress();
        WalletTransaction walletTransaction = createSpendingTransaction(wallet, new SilentPayment(spAddress, "SP payment", 100000L, false), 10.0d);

        TransactionOutput spOutput = walletTransaction.getTransaction().getOutputs().stream()
                .filter(txOutput -> txOutput.getValue() == 100000L).findFirst().orElseThrow();
        Assertions.assertEquals(0, spOutput.getScriptBytes().length, "A silent payment output script is only computed when the transaction is signed");

        double estimatedVSize = walletTransaction.getVirtualSize();
        Assertions.assertEquals(10.0d, walletTransaction.getFeeRate(), 0.1d, "The transaction must pay the chosen fee rate");

        //Computing the output script, as computeSilentPaymentOutputs does after signing, must arrive at the size the fee was derived from
        spOutput.setScriptBytes(ScriptType.P2TR.getOutputScript(Utils.hexToBytes("1111111111111111111111111111111111111111111111111111111111111111")).getProgram());
        Assertions.assertEquals(estimatedVSize, walletTransaction.getTransaction().getVirtualSize(), "The estimate must be the size of the broadcast transaction");
    }

    @Test
    public void testSilentPaymentChangeOutputIsSizedForFee() throws InsufficientFundsException {
        //A silent payments wallet sending to another silent payment address has two placeholder outputs, the payment and its own change
        Wallet wallet = buildFundedSpWallet();
        SilentPaymentAddress spAddress = SilentPaymentScanAddress.fromKeyString(SP_SCAN_ADDRESS).getSilentPaymentAddress();
        WalletTransaction walletTransaction = createSpendingTransaction(wallet, new SilentPayment(spAddress, "SP payment", 100000L, false), 10.0d);
        Assertions.assertEquals(2, walletTransaction.getTransaction().getOutputs().size(), "The payment should require a change output");
        Assertions.assertTrue(walletTransaction.getTransaction().getOutputs().stream().allMatch(txOutput -> txOutput.getScriptBytes().length == 0), "Both outputs should be placeholders");

        double estimatedVSize = walletTransaction.getVirtualSize();
        Assertions.assertEquals(10.0d, walletTransaction.getFeeRate(), 0.1d);

        for(TransactionOutput txOutput : walletTransaction.getTransaction().getOutputs()) {
            if(txOutput.getScriptBytes().length == 0) {
                txOutput.setScriptBytes(ScriptType.P2TR.getOutputScript(Utils.hexToBytes("1111111111111111111111111111111111111111111111111111111111111111")).getProgram());
            }
        }

        Assertions.assertEquals(estimatedVSize, walletTransaction.getTransaction().getVirtualSize());
    }

    @Test
    public void testUnresolvedSilentPaymentOutputVSize() throws InsufficientFundsException {
        Wallet wallet = buildSpendingWallet();
        SilentPaymentAddress spAddress = SilentPaymentScanAddress.fromKeyString(SP_SCAN_ADDRESS).getSilentPaymentAddress();
        WalletTransaction walletTransaction = createSpendingTransaction(wallet, new SilentPayment(spAddress, "SP payment", 100000L, false), 10.0d);

        //A transaction sized from an unsigned PSBT is short of what computing the silent payment output scripts adds to it
        PSBT psbt = walletTransaction.createPSBT();
        double unsignedVSize = psbt.getTransaction().getVirtualSize();
        for(PSBTOutput psbtOutput : psbt.getPsbtOutputs()) {
            if(psbtOutput.getSilentPaymentAddress() != null) {
                psbtOutput.setScript(ScriptType.P2TR.getOutputScript(Utils.hexToBytes("1111111111111111111111111111111111111111111111111111111111111111")));
            }
        }

        Assertions.assertEquals(unsignedVSize + SilentPayment.OUTPUT_SCRIPT_LENGTH, psbt.getTransaction().getVirtualSize());
    }

    @Test
    public void testComputedSilentPaymentOutputIsNotSizedTwice() throws InsufficientFundsException {
        //A wallet transaction read back from a signed PSBT holds silent payment outputs whose scripts have been computed, and is sized as it stands
        Wallet wallet = buildSpendingWallet();
        SilentPaymentAddress spAddress = SilentPaymentScanAddress.fromKeyString(SP_SCAN_ADDRESS).getSilentPaymentAddress();
        WalletTransaction walletTransaction = createSpendingTransaction(wallet, new SilentPayment(spAddress, "SP payment", 100000L, false), 10.0d);

        TransactionOutput spOutput = walletTransaction.getTransaction().getOutputs().stream()
                .filter(txOutput -> txOutput.getValue() == 100000L).findFirst().orElseThrow();
        Script computedScript = ScriptType.P2TR.getOutputScript(Utils.hexToBytes("1111111111111111111111111111111111111111111111111111111111111111"));
        spOutput.setScriptBytes(computedScript.getProgram());

        List<WalletTransaction.Output> outputs = walletTransaction.getOutputs();
        WalletTransaction computed = new WalletTransaction(wallet, walletTransaction.getTransaction(), Collections.emptyList(), walletTransaction.getSelectedUtxoSets(),
                walletTransaction.getPayments(), outputs, walletTransaction.getFee());

        Assertions.assertTrue(outputs.stream().anyMatch(output -> output instanceof WalletTransaction.SilentPaymentOutput));
        Assertions.assertEquals(computed.getTransaction().getVirtualSize(), computed.getVirtualSize(), "A computed silent payment output must not be sized twice");
        Assertions.assertEquals(10.0d, computed.getFeeRate(), 0.1d);
    }

    @Test
    public void testHdOutputSizeIsUnchanged() throws InsufficientFundsException, InvalidAddressException {
        Wallet wallet = buildSpendingWallet();
        WalletTransaction walletTransaction = createSpendingTransaction(wallet, new Payment(Address.fromString("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), "Payment", 100000L, false), 10.0d);

        Assertions.assertEquals(walletTransaction.getTransaction().getVirtualSize(), walletTransaction.getVirtualSize(), "A transaction without silent payment outputs needs no adjustment");
        Assertions.assertEquals(10.0d, walletTransaction.getFeeRate(), 0.1d);
    }

    @Test
    public void testSilentPaymentNodeOutputDescriptor() {
        Wallet wallet = buildValidSpWallet();
        WalletNode addressNode = wallet.getNode(KeyPurpose.RECEIVE).addSilentPaymentChild(wallet, 0, Utils.hexToBytes("c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"));

        //The node key is already the output key, so the descriptor must be the raw form that does not tweak it again
        String outputDescriptor = wallet.getOutputDescriptor(addressNode);
        String outputKey = Utils.bytesToHex(addressNode.getPubKey().getPubKeyXCoord());
        Assertions.assertEquals("rawtr(" + outputKey + ")", outputDescriptor);

        //The key the descriptor names must be the one the address pays to
        Assertions.assertEquals(outputKey, Utils.bytesToHex(ScriptType.P2TR.getPublicKeyFromScript(wallet.getOutputScript(addressNode)).getPubKeyXCoord()));
    }

    @Test
    public void testHdNodeOutputDescriptorIsUnchanged() throws MnemonicException {
        Wallet wallet = buildSigningWallet(ScriptType.P2TR);
        WalletNode addressNode = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();

        //A taproot key is the internal key, which tr() tweaks to arrive at the address
        String outputDescriptor = wallet.getOutputDescriptor(addressNode);
        Assertions.assertEquals("tr(" + Utils.bytesToHex(addressNode.getPubKey().getPubKeyXCoord()) + ")", outputDescriptor);
        Assertions.assertNotEquals(Utils.bytesToHex(addressNode.getPubKey().getPubKeyXCoord()),
                Utils.bytesToHex(ScriptType.P2TR.getPublicKeyFromScript(wallet.getOutputScript(addressNode)).getPubKeyXCoord()));
    }

    @Test
    public void testSignatureOverUnresolvedSilentPaymentOutputIsRejected() throws InsufficientFundsException {
        Wallet wallet = buildSpendingWallet();
        SilentPaymentAddress spAddress = SilentPaymentScanAddress.fromKeyString(SP_SCAN_ADDRESS).getSilentPaymentAddress();
        WalletTransaction walletTransaction = createSpendingTransaction(wallet, new SilentPayment(spAddress, "SP payment", 100000L, false), 10.0d);
        PSBT psbt = walletTransaction.createPSBT();

        //Unresolved outputs are not themselves a problem, being what the wallet hands a signer to compute
        Assertions.assertDoesNotThrow(() -> wallet.verifySilentPaymentScripts(psbt));

        //A signer that returns signatures without computing them has committed to an empty output script
        PSBTInput psbtInput = psbt.getPsbtInputs().getFirst();
        psbtInput.getPartialSignatures().put(ECKey.fromPublicOnly(ECKey.fromPrivate(Utils.hexToBytes("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2")).getPubKey()),
                TransactionSignature.dummy(ScriptType.P2WPKH.getSignatureType()));

        Assertions.assertThrows(InvalidSilentPaymentException.class, () -> wallet.verifySilentPaymentScripts(psbt));
    }

    @Test
    public void testSignatureWithoutSilentPaymentOutputsIsAccepted() throws InsufficientFundsException, InvalidAddressException {
        Wallet wallet = buildSpendingWallet();
        WalletTransaction walletTransaction = createSpendingTransaction(wallet, new Payment(Address.fromString("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), "Payment", 100000L, false), 10.0d);
        PSBT psbt = walletTransaction.createPSBT();

        psbt.getPsbtInputs().getFirst().getPartialSignatures().put(ECKey.fromPublicOnly(ECKey.fromPrivate(Utils.hexToBytes("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2")).getPubKey()),
                TransactionSignature.dummy(ScriptType.P2WPKH.getSignatureType()));

        //Called directly rather than through the single argument overload, which returns before reaching the check for
        //a PSBT carrying no silent payment outputs. A caller bypassing that wrapper must still not have its signatures refused
        Assertions.assertDoesNotThrow(() -> wallet.verifySilentPaymentScripts(psbt, wallet.getSigningNodes(psbt)));
    }

    private Wallet buildFundedSpWallet() {
        Wallet wallet = buildValidSpWallet();
        wallet.setStoredBlockHeight(800006);
        WalletNode addressNode = wallet.getNode(KeyPurpose.RECEIVE).addSilentPaymentChild(wallet, 0, Utils.hexToBytes("c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"));

        Transaction funding = new Transaction();
        funding.addInput(Sha256Hash.ZERO_HASH, 0, new Script(new byte[0]));
        funding.addOutput(1000000L, wallet.getAddress(addressNode));
        wallet.updateTransactions(Map.of(funding.getTxId(), new BlockTransaction(funding.getTxId(), 800000, new Date(), 0L, funding)));
        addressNode.getTransactionOutputs().add(new BlockTransactionHashIndex(funding.getTxId(), 800000, new Date(), 0L, 0, 1000000L));

        return wallet;
    }

    private Wallet buildSpendingWallet() {
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_HD);
        wallet.setScriptType(ScriptType.P2WPKH);
        Keystore keystore = new Keystore();
        keystore.setKeyDerivation(new KeyDerivation("00000000", "m/84'/0'/0'"));
        keystore.setExtendedPublicKey(ExtendedKey.fromDescriptor("xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj"));
        wallet.getKeystores().add(keystore);
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_HD, ScriptType.P2WPKH, wallet.getKeystores(), 1));
        wallet.setStoredBlockHeight(800006);

        WalletNode receiveNode = wallet.getNode(KeyPurpose.RECEIVE);
        receiveNode.fillToIndex(0);
        WalletNode addressNode = receiveNode.getChildren().iterator().next();

        Transaction funding = new Transaction();
        funding.addInput(Sha256Hash.ZERO_HASH, 0, new Script(new byte[0]));
        funding.addOutput(1000000L, wallet.getAddress(addressNode));
        wallet.updateTransactions(Map.of(funding.getTxId(), new BlockTransaction(funding.getTxId(), 800000, new Date(), 0L, funding)));
        addressNode.getTransactionOutputs().add(new BlockTransactionHashIndex(funding.getTxId(), 800000, new Date(), 0L, 0, 1000000L));

        return wallet;
    }

    private WalletTransaction createSpendingTransaction(Wallet wallet, Payment payment, double feeRate) throws InsufficientFundsException {
        TransactionParameters params = new TransactionParameters(List.of(new PriorityUtxoSelector(800006)), Collections.emptyList(), List.of(payment), Collections.emptyList(),
                Collections.emptySet(), feeRate, 1.0d, 1.0d, null, 800006, false, false, true);

        return wallet.createWalletTransaction(params);
    }

    private Wallet buildValidSpWallet() {
        ECKey scanKey = ECKey.fromPrivate(Utils.hexToBytes("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"));
        ECKey spendKey = ECKey.fromPrivate(Utils.hexToBytes("b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3"));
        SilentPaymentScanAddress spAddr = new SilentPaymentScanAddress(scanKey, ECKey.fromPublicOnly(spendKey));

        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_SP);
        wallet.setScriptType(ScriptType.P2TR);
        Keystore keystore = new Keystore();
        keystore.setSilentPaymentScanAddress(spAddr);
        keystore.setKeyDerivation(new KeyDerivation("deadbeef", "m/352'/0'/0'"));
        wallet.getKeystores().add(keystore);
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_SP, ScriptType.P2TR, wallet.getKeystores(), 1));
        return wallet;
    }

    private Wallet buildFundedWallet(Script opReturnScript, boolean addWalletTransaction) {
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_HD);
        wallet.setScriptType(ScriptType.P2WPKH);
        Keystore keystore = new Keystore();
        keystore.setKeyDerivation(new KeyDerivation("00000000", "m/84'/0'/0'"));
        keystore.setExtendedPublicKey(ExtendedKey.fromDescriptor("xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj"));
        wallet.getKeystores().add(keystore);
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_HD, ScriptType.P2WPKH, wallet.getKeystores(), 1));
        wallet.setStoredBlockHeight(800006);

        WalletNode receiveNode = wallet.getNode(KeyPurpose.RECEIVE);
        receiveNode.fillToIndex(0);
        WalletNode addressNode = receiveNode.getChildren().iterator().next();

        //An unsolicited payment to a known receive address, carrying an OP_RETURN output alongside it
        Transaction transaction = new Transaction();
        transaction.addInput(Sha256Hash.ZERO_HASH, 0, new Script(new byte[0]));
        transaction.addOutput(10000, wallet.getAddress(addressNode));
        transaction.addOutput(0, opReturnScript);

        Date date = new Date();
        if(addWalletTransaction) {
            wallet.updateTransactions(Map.of(transaction.getTxId(), new BlockTransaction(transaction.getTxId(), 800000, date, 0L, transaction)));
        }
        addressNode.setTransactionOutputs(new TreeSet<>(List.of(new BlockTransactionHashIndex(transaction.getTxId(), 800000, date, 0L, 0, 10000))));

        return wallet;
    }

    @Test
    public void testSignedKeystoresSigHashAll() throws MnemonicException {
        Wallet wallet = buildSigningWallet(ScriptType.P2WPKH);
        Transaction transaction = signInput(wallet, SigHash.ALL.value);
        Assertions.assertEquals(1, wallet.getSignedKeystores(transaction).values().stream().mapToInt(Map::size).sum());
    }

    @Test
    public void testSignedKeystoresSigHashSingle() throws MnemonicException {
        Wallet wallet = buildSigningWallet(ScriptType.P2WPKH);
        Transaction transaction = signInput(wallet, SigHash.SINGLE.value);
        Assertions.assertEquals(1, wallet.getSignedKeystores(transaction).values().stream().mapToInt(Map::size).sum());
    }

    @Test
    public void testSignedKeystoresNonCanonicalSigHashFlags() throws MnemonicException {
        Wallet wallet = buildSigningWallet(ScriptType.P2WPKH);
        //Not a defined SigHash value, but SIGHASH_ALL under Bitcoin Core's bit testing
        Transaction transaction = signInput(wallet, (byte)0x41);
        Assertions.assertEquals(1, wallet.getSignedKeystores(transaction).values().stream().mapToInt(Map::size).sum());
    }

    @Test
    public void testSignedKeystoresTaprootSigHashDefault() throws MnemonicException {
        Wallet wallet = buildSigningWallet(ScriptType.P2TR);
        Transaction transaction = signInput(wallet, SigHash.DEFAULT.value);
        Assertions.assertEquals(1, wallet.getSignedKeystores(transaction).values().stream().mapToInt(Map::size).sum());
    }

    @Test
    public void testSignedKeystoresTaprootSigHashAll() throws MnemonicException {
        Wallet wallet = buildSigningWallet(ScriptType.P2TR);
        //A 65 byte key path signature carrying an explicit SIGHASH_ALL, rather than the 64 byte SIGHASH_DEFAULT form
        Transaction transaction = signInput(wallet, SigHash.ALL.value);
        Assertions.assertEquals(1, wallet.getSignedKeystores(transaction).values().stream().mapToInt(Map::size).sum());
    }

    @Test
    public void testSignedKeystoresTaprootSigHashSingle() throws MnemonicException {
        Wallet wallet = buildSigningWallet(ScriptType.P2TR);
        Transaction transaction = signInput(wallet, SigHash.SINGLE.value);
        Assertions.assertEquals(1, wallet.getSignedKeystores(transaction).values().stream().mapToInt(Map::size).sum());
    }

    private Wallet buildSigningWallet(ScriptType scriptType) throws MnemonicException {
        String words = "absent essay fox snake vast pumpkin height crouch silent bulb excuse razor";
        DeterministicSeed seed = new DeterministicSeed(words, "", 0, DeterministicSeed.Type.BIP39);
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_HD);
        wallet.setScriptType(scriptType);
        wallet.getKeystores().add(Keystore.fromSeed(seed, PolicyType.SINGLE_HD, scriptType.getDefaultDerivation()));
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_HD, scriptType, wallet.getKeystores(), 1));
        wallet.getNode(KeyPurpose.RECEIVE).fillToIndex(0);

        return wallet;
    }

    private Transaction signInput(Wallet wallet, byte sigHashFlags) throws MnemonicException {
        WalletNode addressNode = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();
        Script outputScript = wallet.getOutputScript(addressNode);

        Transaction funding = new Transaction();
        funding.addInput(Sha256Hash.ZERO_HASH, 0, new Script(new byte[0]));
        funding.addOutput(100000, outputScript);
        wallet.updateTransactions(Map.of(funding.getTxId(), new BlockTransaction(funding.getTxId(), 800000, new Date(), 0L, funding)));

        Transaction transaction = new Transaction();
        transaction.setVersion(2);
        transaction.addInput(funding.getTxId(), 0, new Script(new byte[0]));
        transaction.addOutput(90000, outputScript);

        ECKey key = wallet.getKeystores().getFirst().getKey(addressNode);
        if(wallet.getScriptType() == ScriptType.P2TR) {
            Sha256Hash hash = transaction.hashForTaprootSignature(List.of(funding.getOutputs().getFirst()), 0, false, outputScript, sigHashFlags, null);
            SchnorrSignature schnorrSignature = key.getTweakedOutputKey().signSchnorr(hash);
            TransactionSignature signature = new TransactionSignature(schnorrSignature.r, schnorrSignature.s, TransactionSignature.Type.SCHNORR, sigHashFlags);
            transaction.getInputs().getFirst().setWitness(new TransactionWitness(transaction, signature));
        } else {
            Script scriptCode = ScriptType.P2PKH.getOutputScript(key.getPubKeyHash());
            Sha256Hash hash = transaction.hashForWitnessSignature(0, scriptCode.getProgram(), 100000, sigHashFlags);
            ECDSASignature ecdsaSignature = key.signEcdsa(hash);
            TransactionSignature signature = new TransactionSignature(ecdsaSignature.r, ecdsaSignature.s, TransactionSignature.Type.ECDSA, sigHashFlags);
            transaction.getInputs().getFirst().setWitness(new TransactionWitness(transaction, key, signature));
        }

        return transaction;
    }

    @Test
    public void signedInputsVerifyForEveryScriptType() throws Exception {
        for(ScriptType scriptType : List.of(ScriptType.P2PKH, ScriptType.P2SH_P2WPKH, ScriptType.P2WPKH, ScriptType.P2TR)) {
            assertSignedInputs(scriptType, PolicyType.SINGLE_HD, 1);
        }
        for(ScriptType scriptType : List.of(ScriptType.P2SH, ScriptType.P2SH_P2WSH, ScriptType.P2WSH)) {
            assertSignedInputs(scriptType, PolicyType.MULTI_HD, 3);
        }
    }

    @Test
    public void signedInputsVerifyWhereScriptTypesAreMixed() throws Exception {
        PaymentCode payer = new PaymentCode("PM8TJTLJbPRGxSbc8EJi42Wrr6QbNSaSSVJ5Y3E4pbCYiTHUskHg13935Ubb7q8tx9GVbh2UuRnBc3WSyJHhUrw8KhprKnn9eDznYGieTzFcwQRya4GA");

        //An output of a payment code wallet of each script type spent beside one of the wallet's own, a P2PKH input having an empty witness where the other input has one
        for(ScriptType scriptType : PaymentCode.SEGWIT_SCRIPT_TYPES) {
            for(ScriptType nestedScriptType : PaymentCode.SEGWIT_SCRIPT_TYPES) {
                Wallet wallet = buildSigningWallet(scriptType, PolicyType.SINGLE_HD, 1);
                Wallet nestedWallet = wallet.addChildWallet(payer, nestedScriptType, "payer");
                nestedWallet.setStoredBlockHeight(800006);
                nestedWallet.getNode(KeyPurpose.RECEIVE).fillToIndex(0);
                addFunding(wallet);
                addFunding(nestedWallet);

                Transaction signed = new Transaction(createSignedTransaction(wallet, 1_500_000L).bitcoinSerialize());
                Assertions.assertEquals(2, signed.getInputs().size());
                Assertions.assertTrue(wallet.getUnsignedInputs(signed, txid -> getWalletTransactionBody(wallet, txid)).isEmpty(),
                        nestedScriptType + " input beside " + scriptType + " input must verify");

                Transaction altered = new Transaction(signed.bitcoinSerialize());
                altered.getOutputs().getFirst().setScriptBytes(ScriptType.P2WPKH.getOutputScript(Utils.hexToBytes("bb00000000000000000000000000000000000022")).getProgram());
                altered = new Transaction(altered.bitcoinSerialize());

                Assertions.assertNotEquals(signed.getTxId(), altered.getTxId());
                Assertions.assertEquals(2, wallet.getUnsignedInputs(altered, txid -> getWalletTransactionBody(wallet, txid)).size(),
                        nestedScriptType + " input beside " + scriptType + " input must not verify once the outputs change");
            }
        }
    }

    @Test
    public void signedInputVerifiesBesideAWitnessInputNotFromTheWallet() throws Exception {
        Wallet wallet = buildSigningWallet(ScriptType.P2PKH, PolicyType.SINGLE_HD, 1);
        WalletNode addressNode = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();
        Script outputScript = wallet.getOutputScript(addressNode);
        Transaction funding = addFunding(wallet);

        //A witness input of another wallet, as a payjoin adds, gives every input of the transaction a witness
        Transaction transaction = new Transaction();
        transaction.setVersion(2);
        transaction.addInput(funding.getTxId(), 0, new Script(new byte[0]));
        transaction.addInput(Sha256Hash.wrap("1100000000000000000000000000000000000000000000000000000000000000"), 0, new Script(new byte[0]),
                new TransactionWitness(transaction, List.of(new byte[71], new byte[33])));
        transaction.addOutput(900_000L, outputScript);

        ECKey key = wallet.getKeystores().getFirst().getKey(addressNode);
        ECDSASignature ecdsaSignature = key.signEcdsa(transaction.hashForLegacySignature(0, outputScript, SigHash.ALL));
        TransactionSignature signature = new TransactionSignature(ecdsaSignature.r, ecdsaSignature.s, TransactionSignature.Type.ECDSA, SigHash.ALL.value);
        transaction.getInputs().getFirst().setScriptBytes(ScriptType.P2PKH.getScriptSig(PolicyType.SINGLE_HD, outputScript, key, signature).getProgram());

        Transaction signed = new Transaction(transaction.bitcoinSerialize());
        Assertions.assertTrue(signed.getInputs().getFirst().hasWitness());
        Assertions.assertTrue(wallet.getUnsignedInputs(signed, txid -> getWalletTransactionBody(wallet, txid)).isEmpty());

        Transaction altered = new Transaction(signed.bitcoinSerialize());
        altered.getOutputs().getFirst().setScriptBytes(ScriptType.P2WPKH.getOutputScript(Utils.hexToBytes("bb00000000000000000000000000000000000022")).getProgram());
        Assertions.assertEquals(1, wallet.getUnsignedInputs(new Transaction(altered.bitcoinSerialize()), txid -> getWalletTransactionBody(wallet, txid)).size());
    }

    @Test
    public void taprootInputIsUnsignedWhereASpentTransactionIsUnknown() throws Exception {
        Wallet wallet = buildSigningWallet(ScriptType.P2TR, PolicyType.SINGLE_HD, 1);
        Transaction signed = createSignedTransaction(wallet);

        //A foreign input, as a payjoin adds: the taproot signature hash commits to its output, which must be known for the wallet input to be checked
        Transaction withForeignInput = new Transaction(signed.bitcoinSerialize());
        withForeignInput.addInput(Sha256Hash.wrap("1100000000000000000000000000000000000000000000000000000000000000"), 0, new Script(new byte[0]));

        Assertions.assertEquals(1, wallet.getUnsignedInputs(withForeignInput, txid -> getWalletTransactionBody(wallet, txid)).size());
    }

    @Test
    public void inputsNotFromTheWalletAreNotChecked() throws Exception {
        Wallet wallet = buildSigningWallet(ScriptType.P2WPKH, PolicyType.SINGLE_HD, 1);
        WalletNode addressNode = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();

        Transaction incoming = new Transaction();
        incoming.addInput(Sha256Hash.wrap("1100000000000000000000000000000000000000000000000000000000000000"), 0, new Script(new byte[0]));
        incoming.addOutput(100_000L, wallet.getAddress(addressNode));

        Assertions.assertTrue(wallet.getUnsignedInputs(incoming, txid -> getWalletTransactionBody(wallet, txid)).isEmpty());
    }

    @Test
    public void clearNodesTakesSilentPaymentAddressesFromThePreviousWallet() throws Exception {
        Wallet wallet = buildSigningWallet(ScriptType.P2WPKH, PolicyType.SINGLE_HD, 1);
        SilentPaymentAddress spAddress = SilentPaymentScanAddress.fromKeyString(SP_SCAN_ADDRESS).getSilentPaymentAddress();
        Address removed = wallet.getAddress(wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next());
        Address added = wallet.getAddress(wallet.getNode(KeyPurpose.CHANGE).getChildren().iterator().next());
        wallet.addSilentPaymentAddress(removed, spAddress);

        Wallet copy = wallet.copy();
        wallet.clearSilentPaymentAddress(removed);
        wallet.addSilentPaymentAddress(added, spAddress);
        copy.clearNodes(wallet);

        Assertions.assertEquals(Map.of(added, spAddress), copy.getSilentPaymentAddresses());
        Assertions.assertEquals(Map.of(added, spAddress), copy.copy().getSilentPaymentAddresses());
    }

    @Test
    public void copyKeepsFrozenOutputs() throws Exception {
        Wallet wallet = buildSigningWallet(ScriptType.P2WPKH, PolicyType.SINGLE_HD, 1);
        Sha256Hash hash = Sha256Hash.wrap("1100000000000000000000000000000000000000000000000000000000000000");
        BlockTransactionHashIndex frozen = new BlockTransactionHashIndex(hash, 100, null, null, 0, 10_000);
        frozen.setStatus(Status.FROZEN);
        BlockTransactionHashIndex unfrozen = new BlockTransactionHashIndex(hash, 100, null, null, 1, 10_000);
        wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next().updateTransactionOutputs(wallet, Set.of(frozen, unfrozen));

        List<BlockTransactionHashIndex> copied = List.copyOf(wallet.copy().getNode(KeyPurpose.RECEIVE).getChildren().iterator().next().getTransactionOutputs());
        Assertions.assertEquals(List.of(frozen, unfrozen), copied);
        Assertions.assertEquals(Status.FROZEN, copied.getFirst().getStatus());
        Assertions.assertNull(copied.getLast().getStatus());
    }

    @Test
    public void copyCarriesExternalOutputLabelsWithAndWithoutHistory() throws Exception {
        Wallet wallet = buildSigningWallet(ScriptType.P2WPKH, PolicyType.SINGLE_HD, 1);
        HashIndex output = new HashIndex(Sha256Hash.wrap("1100000000000000000000000000000000000000000000000000000000000000"), 1);
        wallet.setExternalOutputLabel(output, "Supplier");

        Assertions.assertEquals(Map.of(output, "Supplier"), wallet.copy().getExternalOutputLabels());
        Assertions.assertEquals(Map.of(output, "Supplier"), wallet.copy(false).getExternalOutputLabels());

        wallet.clearHistory();
        Assertions.assertEquals("Supplier", wallet.getExternalOutputLabel(output));

        wallet.setExternalOutputLabel(output, " ");
        Assertions.assertTrue(wallet.getExternalOutputLabels().isEmpty());
    }

    @Test
    public void externalOutputLabelsBelongToTheAccountAndToTheMasterOfANestedWallet() throws Exception {
        DeterministicSeed seed = new DeterministicSeed("absent essay fox snake vast pumpkin height crouch silent bulb excuse razor", "", 0, DeterministicSeed.Type.BIP39);
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_HD);
        wallet.setScriptType(ScriptType.P2WPKH);
        wallet.getKeystores().add(Keystore.fromSeed(seed, PolicyType.SINGLE_HD, wallet.getScriptType().getDefaultDerivation()));
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_HD, ScriptType.P2WPKH, wallet.getKeystores(), 1));

        Sha256Hash txid = Sha256Hash.wrap("1100000000000000000000000000000000000000000000000000000000000000");
        HashIndex masterOutput = new HashIndex(txid, 0);
        HashIndex nestedOutput = new HashIndex(txid, 1);
        HashIndex accountOutput = new HashIndex(txid, 2);
        wallet.setExternalOutputLabel(masterOutput, "From master");

        PaymentCode externalPaymentCode = new PaymentCode("PM8TJS2JxQ5ztXUpBBRnpTbcUXbUHy2T1abfrb3KkAAtMEGNbey4oumH7Hc578WgQJhPjBxteQ5GHHToTYHE3A1w6p7tU6KSoFmWBVbFGjKPisZDbP97");
        Wallet nestedWallet = wallet.addChildWallet(externalPaymentCode, ScriptType.P2WPKH, "Nested");
        Wallet accountWallet = wallet.addChildWallet(StandardAccount.ACCOUNT_1);

        Assertions.assertTrue(accountWallet.getExternalOutputLabels().isEmpty(), "A new account does not start with the labels of the wallet it was copied from");
        Assertions.assertEquals("From master", nestedWallet.getExternalOutputLabel(masterOutput));

        nestedWallet.setExternalOutputLabel(nestedOutput, "From nested");
        accountWallet.setExternalOutputLabel(accountOutput, "From account");

        Assertions.assertEquals(Map.of(masterOutput, "From master", nestedOutput, "From nested"), wallet.getExternalOutputLabels());
        Assertions.assertSame(wallet.getExternalOutputLabels(), nestedWallet.getExternalOutputLabels());
        Assertions.assertEquals(Map.of(accountOutput, "From account"), accountWallet.getExternalOutputLabels());

        Wallet copy = wallet.copy();
        Assertions.assertEquals(Map.of(masterOutput, "From master", nestedOutput, "From nested"), copy.getExternalOutputLabels());
        Assertions.assertEquals(Map.of(accountOutput, "From account"), copy.getChildWallet(accountWallet.getName()).getExternalOutputLabels());
        Assertions.assertEquals("From nested", copy.getChildWallet(nestedWallet.getName()).getExternalOutputLabel(nestedOutput));
    }

    @Test
    public void clearNodesTakesExternalOutputLabelsFromThePreviousWallet() throws Exception {
        Wallet wallet = buildSigningWallet(ScriptType.P2WPKH, PolicyType.SINGLE_HD, 1);
        Sha256Hash txid = Sha256Hash.wrap("1100000000000000000000000000000000000000000000000000000000000000");
        HashIndex removed = new HashIndex(txid, 0);
        HashIndex added = new HashIndex(txid, 1);
        wallet.setExternalOutputLabel(removed, "Removed");

        Wallet copy = wallet.copy();
        wallet.setExternalOutputLabel(removed, null);
        wallet.setExternalOutputLabel(added, "Added");
        copy.clearNodes(wallet);

        Assertions.assertEquals(Map.of(added, "Added"), copy.getExternalOutputLabels());
        Assertions.assertEquals(Map.of(added, "Added"), copy.copy().getExternalOutputLabels());
    }

    private static final Sha256Hash RATE_TXID = Sha256Hash.wrap("2200000000000000000000000000000000000000000000000000000000000000");
    private static final Currency USD = Currency.getInstance("USD");
    private static final Currency EUR = Currency.getInstance("EUR");

    @Test
    public void copyCarriesFiatRatesWithAndWithoutHistoryAndDoesNotShareThem() throws Exception {
        Wallet wallet = buildSigningWallet(ScriptType.P2WPKH, PolicyType.SINGLE_HD, 1);
        FiatRate usdRate = new FiatRate(new BigDecimal("95000.12"), FiatRate.Source.USER);
        FiatRate eurRate = new FiatRate(BigDecimal.ZERO, FiatRate.Source.IMPORTED);
        wallet.setFiatRate(RATE_TXID, USD, usdRate);
        wallet.setFiatRate(RATE_TXID, EUR, eurRate);

        Map<FiatRate.Key, FiatRate> expected = Map.of(new FiatRate.Key(RATE_TXID, USD), usdRate, new FiatRate.Key(RATE_TXID, EUR), eurRate);
        Wallet copy = wallet.copy();
        Assertions.assertEquals(expected, copy.getFiatRates());
        Assertions.assertEquals(expected, wallet.copy(false).getFiatRates());

        //A rate of zero is a recorded rate
        Assertions.assertEquals(eurRate, copy.getFiatRate(RATE_TXID, EUR));
        Assertions.assertNull(copy.getFiatRate(RATE_TXID, Currency.getInstance("GBP")));

        copy.removeFiatRate(RATE_TXID, USD);
        Assertions.assertEquals(expected, wallet.getFiatRates());

        wallet.setFiatRate(RATE_TXID, EUR, null);
        Assertions.assertEquals(Map.of(new FiatRate.Key(RATE_TXID, EUR), eurRate), copy.getFiatRates());

        wallet.clearHistory();
        Assertions.assertEquals(usdRate, wallet.getFiatRate(RATE_TXID, USD));
    }

    @Test
    public void fiatRatesBelongToTheMasterWalletForAccountsAndNestedWallets() throws Exception {
        DeterministicSeed seed = new DeterministicSeed("absent essay fox snake vast pumpkin height crouch silent bulb excuse razor", "", 0, DeterministicSeed.Type.BIP39);
        Wallet wallet = new Wallet();
        wallet.setPolicyType(PolicyType.SINGLE_HD);
        wallet.setScriptType(ScriptType.P2WPKH);
        wallet.getKeystores().add(Keystore.fromSeed(seed, PolicyType.SINGLE_HD, wallet.getScriptType().getDefaultDerivation()));
        wallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_HD, ScriptType.P2WPKH, wallet.getKeystores(), 1));

        Sha256Hash nestedTxid = Sha256Hash.wrap("3300000000000000000000000000000000000000000000000000000000000000");
        Sha256Hash accountTxid = Sha256Hash.wrap("4400000000000000000000000000000000000000000000000000000000000000");
        FiatRate masterRate = new FiatRate(new BigDecimal("95000"), FiatRate.Source.USER);
        FiatRate nestedRate = new FiatRate(new BigDecimal("96000"), FiatRate.Source.IMPORTED);
        FiatRate accountRate = new FiatRate(new BigDecimal("97000"), FiatRate.Source.USER);
        wallet.setFiatRate(RATE_TXID, USD, masterRate);

        PaymentCode externalPaymentCode = new PaymentCode("PM8TJS2JxQ5ztXUpBBRnpTbcUXbUHy2T1abfrb3KkAAtMEGNbey4oumH7Hc578WgQJhPjBxteQ5GHHToTYHE3A1w6p7tU6KSoFmWBVbFGjKPisZDbP97");
        Wallet nestedWallet = wallet.addChildWallet(externalPaymentCode, ScriptType.P2WPKH, "Nested");
        Wallet accountWallet = wallet.addChildWallet(StandardAccount.ACCOUNT_1);

        //A transfer between accounts has one rate, whichever side records it
        Assertions.assertEquals(masterRate, accountWallet.getFiatRate(RATE_TXID, USD));
        Assertions.assertEquals(masterRate, nestedWallet.getFiatRate(RATE_TXID, USD));

        nestedWallet.setFiatRate(nestedTxid, USD, nestedRate);
        accountWallet.setFiatRate(accountTxid, USD, accountRate);

        Map<FiatRate.Key, FiatRate> expected = Map.of(new FiatRate.Key(RATE_TXID, USD), masterRate, new FiatRate.Key(nestedTxid, USD), nestedRate, new FiatRate.Key(accountTxid, USD), accountRate);
        Assertions.assertEquals(expected, wallet.getFiatRates());
        Assertions.assertSame(wallet.getFiatRates(), nestedWallet.getFiatRates());
        Assertions.assertSame(wallet.getFiatRates(), accountWallet.getFiatRates());

        accountWallet.removeFiatRate(RATE_TXID, USD);
        Assertions.assertNull(wallet.getFiatRate(RATE_TXID, USD));

        Wallet copy = wallet.copy();
        Assertions.assertEquals(wallet.getFiatRates(), copy.getFiatRates());
        Assertions.assertNotSame(wallet.getFiatRates(), copy.getFiatRates());
        Assertions.assertSame(copy.getFiatRates(), copy.getChildWallet(accountWallet.getName()).getFiatRates());
        Assertions.assertEquals(nestedRate, copy.getChildWallet(nestedWallet.getName()).getFiatRate(nestedTxid, USD));
    }

    @Test
    public void clearNodesTakesFiatRatesFromThePreviousWallet() throws Exception {
        Wallet wallet = buildSigningWallet(ScriptType.P2WPKH, PolicyType.SINGLE_HD, 1);
        FiatRate fiatRate = new FiatRate(new BigDecimal("95000"), FiatRate.Source.USER);
        wallet.setFiatRate(RATE_TXID, USD, fiatRate);

        Wallet copy = wallet.copy();
        wallet.removeFiatRate(RATE_TXID, USD);
        wallet.setFiatRate(RATE_TXID, EUR, fiatRate);
        copy.clearNodes(wallet);

        Assertions.assertEquals(Map.of(new FiatRate.Key(RATE_TXID, EUR), fiatRate), copy.getFiatRates());
        Assertions.assertEquals(Map.of(new FiatRate.Key(RATE_TXID, EUR), fiatRate), copy.copy().getFiatRates());
    }

    private void assertSignedInputs(ScriptType scriptType, PolicyType policyType, int keystoreCount) throws Exception {
        Wallet wallet = buildSigningWallet(scriptType, policyType, keystoreCount);
        Transaction signed = createSignedTransaction(wallet);

        Assertions.assertTrue(wallet.getUnsignedInputs(signed, txid -> getWalletTransactionBody(wallet, txid)).isEmpty(), scriptType + " inputs must verify");

        Transaction altered = new Transaction(signed.bitcoinSerialize());
        altered.getOutputs().getFirst().setScriptBytes(ScriptType.P2WPKH.getOutputScript(Utils.hexToBytes("bb00000000000000000000000000000000000022")).getProgram());
        altered = new Transaction(altered.bitcoinSerialize());

        Assertions.assertNotEquals(signed.getTxId(), altered.getTxId());
        Assertions.assertEquals(altered.getInputs().size(), wallet.getUnsignedInputs(altered, txid -> getWalletTransactionBody(wallet, txid)).size(),
                scriptType + " inputs must not verify once the outputs change");
    }

    private Transaction createSignedTransaction(Wallet wallet) throws Exception {
        addFunding(wallet);

        return createSignedTransaction(wallet, 500_000L);
    }

    private Transaction addFunding(Wallet wallet) {
        WalletNode addressNode = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();

        Transaction funding = new Transaction();
        funding.addInput(Sha256Hash.ZERO_HASH, 0, new Script(new byte[0]));
        funding.addOutput(1_000_000L, wallet.getAddress(addressNode));
        wallet.updateTransactions(Map.of(funding.getTxId(), new BlockTransaction(funding.getTxId(), 800000, new Date(), 0L, funding)));
        addressNode.getTransactionOutputs().add(new BlockTransactionHashIndex(funding.getTxId(), 800000, new Date(), 0L, 0, 1_000_000L));

        return funding;
    }

    private Transaction createSignedTransaction(Wallet wallet, long amount) throws Exception {
        WalletNode addressNode = wallet.getNode(KeyPurpose.RECEIVE).getChildren().iterator().next();
        TransactionParameters params = new TransactionParameters(List.of(new PriorityUtxoSelector(800006)), Collections.emptyList(),
                List.of(new Payment(wallet.getAddress(addressNode), "test", amount, false)), Collections.emptyList(),
                Collections.emptySet(), 10.0d, 1.0d, 1.0d, null, 800006, false, false, true);
        PSBT psbt = wallet.createWalletTransaction(params).createPSBT();
        wallet.sign(psbt);
        wallet.finalise(psbt);

        return psbt.extractTransaction();
    }

    private Wallet buildSigningWallet(ScriptType scriptType, PolicyType policyType, int keystoreCount) throws MnemonicException {
        Wallet wallet = new Wallet();
        wallet.setPolicyType(policyType);
        wallet.setScriptType(scriptType);

        for(int i = 0; i < keystoreCount; i++) {
            DeterministicSeed seed = new DeterministicSeed(Utils.hexToBytes(String.format("%032x", i + 1)), "", 0);
            Keystore keystore = Keystore.fromSeed(seed, policyType, scriptType.getDefaultDerivation());
            keystore.setLabel("Keystore " + (i + 1));
            wallet.getKeystores().add(keystore);
        }

        wallet.setDefaultPolicy(Policy.getPolicy(policyType, scriptType, wallet.getKeystores(), keystoreCount > 1 ? 2 : null));
        wallet.setStoredBlockHeight(800006);
        wallet.getNode(KeyPurpose.RECEIVE).fillToIndex(0);

        return wallet;
    }

    private static Transaction getWalletTransactionBody(Wallet wallet, Sha256Hash txid) {
        BlockTransaction blockTransaction = wallet.getWalletTransaction(txid);
        return blockTransaction == null ? null : blockTransaction.getTransaction();
    }
}
