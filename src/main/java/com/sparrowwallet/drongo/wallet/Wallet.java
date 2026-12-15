package com.sparrowwallet.drongo.wallet;

import com.sparrowwallet.drongo.*;
import com.sparrowwallet.drongo.address.Address;
import com.sparrowwallet.drongo.bip47.PaymentCode;
import com.sparrowwallet.drongo.crypto.ChildNumber;
import com.sparrowwallet.drongo.crypto.DeterministicKey;
import com.sparrowwallet.drongo.crypto.ECKey;
import com.sparrowwallet.drongo.crypto.Key;
import com.sparrowwallet.drongo.policy.Policy;
import com.sparrowwallet.drongo.policy.PolicyType;
import com.sparrowwallet.drongo.protocol.*;
import com.sparrowwallet.drongo.psbt.PSBT;
import com.sparrowwallet.drongo.psbt.PSBTInput;
import com.sparrowwallet.drongo.psbt.PSBTOutput;
import com.sparrowwallet.drongo.psbt.PSBTProofException;
import com.sparrowwallet.drongo.silentpayments.*;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static com.sparrowwallet.drongo.protocol.ScriptType.*;
import static com.sparrowwallet.drongo.protocol.Transaction.WITNESS_SCALE_FACTOR;

public class Wallet extends Persistable implements Comparable<Wallet> {
    public static final int DEFAULT_LOOKAHEAD = 20;
    public static final int SEARCH_LOOKAHEAD = 4000;
    public static final String ALLOW_DERIVATIONS_MATCHING_OTHER_SCRIPT_TYPES_PROPERTY = "com.sparrowwallet.allowDerivationsMatchingOtherScriptTypes";
    public static final String ALLOW_DERIVATIONS_MATCHING_OTHER_NETWORKS_PROPERTY = "com.sparrowwallet.allowDerivationsMatchingOtherNetworks";

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private String name;
    private String label;
    private Wallet masterWallet;
    private List<Wallet> childWallets = new ArrayList<>();
    private Network network = Network.getCanonical();
    private PolicyType policyType;
    private ScriptType scriptType;
    private Policy defaultPolicy;
    private List<Keystore> keystores = new ArrayList<>();
    private final TreeSet<WalletNode> purposeNodes = new TreeSet<>();
    private final Map<Sha256Hash, BlockTransaction> transactions = new HashMap<>();
    private final Map<String, String> detachedLabels = new HashMap<>();
    private WalletConfig walletConfig;
    private final Map<TableType, WalletTable> walletTables = new HashMap<>();
    private final Map<Address, SilentPaymentAddress> silentPaymentAddresses = new HashMap<>();
    private final Map<HashIndex, String> externalOutputLabels = new HashMap<>();
    private final Map<FiatRate.Key, FiatRate> fiatRates = new HashMap<>();
    private MixConfig mixConfig;
    private final Map<Sha256Hash, UtxoMixData> utxoMixes = new HashMap<>();
    private Integer storedBlockHeight;
    private Integer gapLimit;
    private Integer watchLast;
    private Date birthDate;
    private Integer birthHeight;

    public Wallet() {
    }

    public Wallet(String name) {
        this.name = name;
    }

    public Wallet(String name, PolicyType policyType, ScriptType scriptType) {
        this(name, policyType, scriptType, null);
    }

    public Wallet(String name, PolicyType policyType, ScriptType scriptType, Date birthDate) {
        this.name = name;
        this.policyType = policyType;
        this.scriptType = scriptType;
        this.birthDate = birthDate;
        this.keystores = Collections.singletonList(new Keystore());
        this.defaultPolicy = Policy.getPolicy(policyType, scriptType, keystores, null);
    }

    public String getName() {
        return name;
    }

    public String getFullName() {
        if(isMasterWallet()) {
            return childWallets.isEmpty() ? name : name + "-" + (label != null && !label.isEmpty() ? label : getAutomaticName());
        }

        return getMasterWallet().getName() + "-" + getDisplayName();
    }

    public String getFullDisplayName() {
        if(isMasterWallet()) {
            return childWallets.isEmpty() ? name : name + " - " + (label != null && !label.isEmpty() ? label : getAutomaticName());
        }

        return getMasterWallet().getName() + " - " + getDisplayName();
    }

    public String getDisplayName() {
        return label != null && !label.isEmpty() ? label : (isMasterWallet() ? getAutomaticName() : name);
    }

    public String getAutomaticName() {
        int account = getAccountIndex();
        return (account < 1 || account > 9) ? "Deposit" : "Account #" + account;
    }

    public String getMasterName() {
        if(isMasterWallet()) {
            return name;
        }

        return getMasterWallet().getName();
    }

    public Wallet addChildWallet(StandardAccount standardAccount) {
        Wallet childWallet = this.copy();

        if(!isMasterWallet()) {
            throw new IllegalStateException("Cannot add child wallet to existing child wallet");
        }

        if(childWallet.containsMasterPrivateKeys() && childWallet.isEncrypted()) {
            throw new IllegalStateException("Cannot derive child wallet xpub from encrypted wallet");
        }

        childWallet.setId(null);
        childWallet.setName(standardAccount.getName());
        childWallet.setLabel(null);
        childWallet.purposeNodes.clear();
        childWallet.transactions.clear();
        childWallet.detachedLabels.clear();
        childWallet.silentPaymentAddresses.clear();
        childWallet.externalOutputLabels.clear();
        childWallet.fiatRates.clear();
        childWallet.walletTables.clear();
        childWallet.childWallets.clear();
        childWallet.storedBlockHeight = null;
        childWallet.gapLimit = standardAccount.getMinimumGapLimit();
        childWallet.birthDate = null;

        if(standardAccount.getRequiredScriptType() != null) {
            childWallet.setScriptType(standardAccount.getRequiredScriptType());
        }

        for(Keystore keystore : childWallet.getKeystores()) {
            List<ChildNumber> derivation = standardAccount.getRequiredScriptType() != null ? standardAccount.getRequiredScriptType().getDefaultDerivation() : keystore.getKeyDerivation().getDerivation();
            List<ChildNumber> childDerivation;
            if(childWallet.getScriptType().getAccount(KeyDerivation.writePath(derivation)) > -1) {
                childDerivation = childWallet.getScriptType().getDefaultDerivation(standardAccount.getChildNumber().num());
            } else {
                childDerivation = derivation.isEmpty() ? new ArrayList<>() : new ArrayList<>(derivation.subList(0, derivation.size() - 1));
                childDerivation.add(standardAccount.getChildNumber());
            }

            if(keystore.hasMasterPrivateKey()) {
                try {
                    Keystore derivedKeystore = keystore.hasSeed() ? Keystore.fromSeed(keystore.getSeed(), childWallet.getPolicyType(), childDerivation) : Keystore.fromMasterPrivateExtendedKey(keystore.getMasterPrivateExtendedKey(), childWallet.getPolicyType(), childDerivation);
                    keystore.setKeyDerivation(derivedKeystore.getKeyDerivation());
                    keystore.setExtendedPublicKey(derivedKeystore.getExtendedPublicKey());
                    keystore.setSilentPaymentScanAddress(derivedKeystore.getSilentPaymentScanAddress());
                } catch(Exception e) {
                    throw new IllegalStateException("Cannot derive keystore for " + standardAccount + " account", e);
                }
            } else {
                keystore.setKeyDerivation(new KeyDerivation(null, KeyDerivation.writePath(childDerivation)));
                keystore.setExtendedPublicKey(null);
                keystore.setSilentPaymentScanAddress(null);
            }
        }

        childWallet.setMasterWallet(this);
        getChildWallets().add(childWallet);
        return childWallet;
    }

    public Wallet getChildWallet(StandardAccount account) {
        for(Wallet childWallet : getChildWallets()) {
            if(!childWallet.isNested()) {
                for(Keystore keystore : childWallet.getKeystores()) {
                    if(keystore.getKeyDerivation().getDerivation().get(keystore.getKeyDerivation().getDerivation().size() - 1).equals(account.getChildNumber())) {
                        return childWallet;
                    }
                }
            }
        }

        return null;
    }

    public Wallet addChildWallet(PaymentCode externalPaymentCode, ScriptType childScriptType, BlockTransactionHashIndex notificationOutput, BlockTransaction notificationTransaction, String label) {
        Wallet bip47Wallet = addChildWallet(externalPaymentCode, childScriptType, label);
        WalletNode notificationNode = bip47Wallet.getNode(KeyPurpose.NOTIFICATION);
        notificationNode.getTransactionOutputs().add(notificationOutput);
        bip47Wallet.updateTransactions(Map.of(notificationTransaction.getHash(), notificationTransaction));

        return bip47Wallet;
    }

    public Wallet addChildWallet(PaymentCode externalPaymentCode, ScriptType childScriptType, String label) {
        if(policyType != PolicyType.SINGLE_HD) {
            throw new IllegalStateException("Cannot add payment code wallet to " + policyType.getName() + " wallet");
        }

        if(!PaymentCode.SEGWIT_SCRIPT_TYPES.contains(scriptType)) {
            throw new IllegalStateException("Cannot add payment code wallet to " + scriptType.getName() + " wallet");
        }

        Keystore masterKeystore = getKeystores().get(0);
        if(masterKeystore.getBip47ExtendedPrivateKey() == null) {
            throw new IllegalStateException("Cannot add payment code wallet, BIP47 extended private key not present");
        }

        Wallet childWallet = new Wallet(childScriptType + "-" + externalPaymentCode.toString());
        childWallet.setLabel(label);
        childWallet.setPolicyType(PolicyType.SINGLE_HD);
        childWallet.setScriptType(childScriptType);
        childWallet.setGapLimit(5);

        Keystore keystore = new Keystore("BIP47");
        keystore.setSource(KeystoreSource.SW_PAYMENT_CODE);
        keystore.setWalletModel(WalletModel.SPARROW);
        List<ChildNumber> derivation = KeyDerivation.getBip47Derivation(getAccountIndex());
        keystore.setKeyDerivation(new KeyDerivation(masterKeystore.getKeyDerivation().getMasterFingerprint(), derivation));
        keystore.setExternalPaymentCode(externalPaymentCode);
        keystore.setBip47ExtendedPrivateKey(masterKeystore.getBip47ExtendedPrivateKey());
        DeterministicKey pubKey = keystore.getBip47ExtendedPrivateKey().getKey().dropPrivateBytes().dropParent();
        keystore.setExtendedPublicKey(new ExtendedKey(pubKey, keystore.getBip47ExtendedPrivateKey().getParentFingerprint(), derivation.get(derivation.size() - 1)));

        childWallet.getKeystores().add(keystore);
        childWallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_HD, scriptType, childWallet.getKeystores(), 1));

        childWallet.setMasterWallet(this);
        getChildWallets().add(childWallet);
        return childWallet;
    }

    public Wallet getChildWallet(PaymentCode externalPaymentCode, ScriptType childScriptType) {
        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.getKeystores().size() == 1 && externalPaymentCode != null && childWallet.getScriptType() == childScriptType &&
                    childWallet.getKeystores().get(0).getExternalPaymentCode() != null &&
                    (externalPaymentCode.equals(childWallet.getKeystores().get(0).getExternalPaymentCode()) ||
                            externalPaymentCode.getNotificationAddress().equals(childWallet.getKeystores().get(0).getExternalPaymentCode().getNotificationAddress()))) {
                return childWallet;
            }
        }

        return null;
    }

    public List<Wallet> getAllWallets() {
        List<Wallet> allWallets = new ArrayList<>();
        Wallet masterWallet = isMasterWallet() ? this : getMasterWallet();
        allWallets.add(masterWallet);
        for(Wallet childWallet : getChildWallets()) {
            if(!childWallet.isNested()) {
                allWallets.add(childWallet);
            }
        }

        return allWallets;
    }

    public boolean hasPaymentCode() {
        return getKeystores().size() == 1 && getKeystores().get(0).getBip47ExtendedPrivateKey() != null && policyType == PolicyType.SINGLE_HD
                && PaymentCode.SEGWIT_SCRIPT_TYPES.contains(scriptType);
    }

    public PaymentCode getPaymentCode() {
        if(hasPaymentCode()) {
            return getKeystores().get(0).getPaymentCode();
        }

        return null;
    }

    public Wallet getNotificationWallet() {
        if(isMasterWallet() && hasPaymentCode()) {
            Wallet notificationWallet = new Wallet();
            notificationWallet.setPolicyType(PolicyType.SINGLE_HD);
            notificationWallet.setScriptType(ScriptType.P2PKH);
            notificationWallet.setGapLimit(0);

            Keystore masterKeystore = getKeystores().get(0);

            Keystore keystore = new Keystore();
            keystore.setSource(KeystoreSource.SW_WATCH);
            keystore.setWalletModel(WalletModel.SPARROW);
            keystore.setKeyDerivation(new KeyDerivation(masterKeystore.getKeyDerivation().getMasterFingerprint(), KeyDerivation.getBip47Derivation(getAccountIndex())));
            keystore.setExtendedPublicKey(masterKeystore.getBip47ExtendedPrivateKey());
            keystore.setBip47ExtendedPrivateKey(masterKeystore.getBip47ExtendedPrivateKey());

            notificationWallet.getKeystores().add(keystore);
            notificationWallet.setDefaultPolicy(Policy.getPolicy(PolicyType.SINGLE_HD, ScriptType.P2PKH, notificationWallet.getKeystores(), 1));

            return notificationWallet;
        }

        return null;
    }

    public Map<BlockTransaction, WalletNode> getNotificationTransaction(PaymentCode externalPaymentCode) {
        Address notificationAddress = externalPaymentCode.getNotificationAddress();
        for(Map.Entry<BlockTransactionHashIndex, WalletNode> txoEntry : getWalletTxos().entrySet()) {
            if(txoEntry.getKey().isSpent()) {
                BlockTransaction blockTransaction = getWalletTransaction(txoEntry.getKey().getSpentBy().getHash());
                if(blockTransaction != null) {
                    TransactionInput txInput0 = blockTransaction.getTransaction().getInputs().get(0);
                    for(TransactionOutput txOutput : blockTransaction.getTransaction().getOutputs()) {
                        if(notificationAddress.equals(txOutput.getScript().getToAddress())
                                && txoEntry.getValue().getTransactionOutputs().stream().anyMatch(ref -> ref.getHash().equals(txInput0.getOutpoint().getHash()) && ref.getIndex() == txInput0.getOutpoint().getIndex())) {
                            try {
                                PaymentCode.getOpReturnData(blockTransaction.getTransaction());
                                return Map.of(blockTransaction, txoEntry.getValue());
                            } catch(Exception e) {
                                //ignore
                            }
                        }
                    }
                }
            }
        }

        return Collections.emptyMap();
    }

    public boolean isNested() {
        return isBip47();
    }

    public boolean isBip47() {
        return !isMasterWallet() && getKeystores().size() == 1 && getKeystores().get(0).getSource() == KeystoreSource.SW_PAYMENT_CODE;
    }

    public boolean canSendSilentPayments() {
        return getKeystores().size() == 1 && (policyType == PolicyType.SINGLE_HD || policyType == PolicyType.SINGLE_SP) && SilentPayment.VALID_INPUT_SCRIPT_TYPES.contains(scriptType);
    }

    public boolean hasSilentPaymentScanAddress() {
        return getKeystores().size() == 1 && policyType == PolicyType.SINGLE_SP && keystores.getFirst().getSilentPaymentScanAddress() != null;
    }

    public SilentPaymentScanAddress getSilentPaymentScanAddress() {
        if(hasSilentPaymentScanAddress()) {
            return getKeystores().getFirst().getSilentPaymentScanAddress();
        }

        return null;
    }

    public StandardAccount getStandardAccountType() {
        int accountIndex = getAccountIndex();
        return Arrays.stream(StandardAccount.values()).filter(standardAccount -> standardAccount.getChildNumber().num() == accountIndex).findFirst().orElse(null);
    }

    public int getAccountIndex() {
        int index = -1;

        for(Keystore keystore : getKeystores()) {
            if(keystore.getKeyDerivation() != null) {
                int keystoreAccount = getScriptType().getAccount(keystore.getKeyDerivation().getDerivationPath());
                if(keystoreAccount != -1 && (index == -1 || keystoreAccount == index)) {
                    index = keystoreAccount;
                } else if(!keystore.getKeyDerivation().getDerivation().isEmpty()) {
                    keystoreAccount = keystore.getKeyDerivation().getDerivation().get(keystore.getKeyDerivation().getDerivation().size() - 1).num();
                    if(index == -1 || keystoreAccount == index) {
                        index = keystoreAccount;
                    }
                }
            }
        }

        return index;
    }

    public boolean isWhirlpoolMasterWallet() {
        if(!isMasterWallet()) {
            return false;
        }

        Set<StandardAccount> whirlpoolAccounts = new HashSet<>(Set.of(StandardAccount.WHIRLPOOL_PREMIX, StandardAccount.WHIRLPOOL_POSTMIX, StandardAccount.WHIRLPOOL_BADBANK));
        for(Wallet childWallet : getChildWallets()) {
            if(!childWallet.isNested()) {
                whirlpoolAccounts.remove(childWallet.getStandardAccountType());
            }
        }

        return whirlpoolAccounts.isEmpty();
    }

    public boolean isWhirlpoolChildWallet() {
        return !isMasterWallet() && getStandardAccountType() != null && StandardAccount.isWhirlpoolAccount(getStandardAccountType());
    }

    public boolean isWhirlpoolMixWallet() {
        return !isMasterWallet() && getMasterWallet().isWhirlpoolMasterWallet() && StandardAccount.isWhirlpoolMixAccount(getStandardAccountType());
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getLabel() {
        return label;
    }

    public void setLabel(String label) {
        this.label = label;
    }

    public Network getNetwork() {
        return network;
    }

    public void setNetwork(Network network) {
        this.network = network;
    }

    public PolicyType getPolicyType() {
        return policyType;
    }

    public void setPolicyType(PolicyType policyType) {
        this.policyType = policyType;
    }

    public ScriptType getScriptType() {
        return scriptType;
    }

    public void setScriptType(ScriptType scriptType) {
        this.scriptType = scriptType;
    }

    public Policy getDefaultPolicy() {
        return defaultPolicy;
    }

    public void setDefaultPolicy(Policy defaultPolicy) {
        this.defaultPolicy = defaultPolicy;
    }

    public List<Keystore> getKeystores() {
        return keystores;
    }

    public Map<Sha256Hash, BlockTransaction> getTransactions() {
        return Collections.unmodifiableMap(transactions);
    }

    public synchronized void updateTransactions(Map<Sha256Hash, BlockTransaction> updatedTransactions) {
        for(BlockTransaction blockTx : updatedTransactions.values()) {
            if(!transactions.isEmpty()) {
                BlockTransaction oldTx = transactions.get(blockTx.getHash());
                if(oldTx != null && oldTx.getLabel() != null) {
                    blockTx.setLabel(oldTx.getLabel());
                }
            }

            if(!detachedLabels.isEmpty()) {
                String label = detachedLabels.remove(blockTx.getHashAsString());
                if(label != null && (blockTx.getLabel() == null || blockTx.getLabel().isEmpty())) {
                    blockTx.setLabel(label);
                }
            }
        }

        transactions.putAll(updatedTransactions);

        if(!transactions.isEmpty()) {
            birthDate = transactions.values().stream().map(BlockTransactionHash::getDate).filter(Objects::nonNull).min(Date::compareTo).orElse(birthDate);
        }
    }

    /**
     * Removes the unconfirmed transactions no output of this wallet refers to. The label of one removed is kept for its return unless it was taken from the addresses it pays.
     *
     * @return the transactions removed
     */
    public synchronized Map<Sha256Hash, BlockTransaction> removeUnusedTransactions() {
        if(transactions.values().stream().noneMatch(blkTx -> blkTx.getHeight() <= 0)) {
            return Collections.emptyMap();
        }

        Set<Sha256Hash> outputTransactions = getOutputTransactionHashes();
        Map<Sha256Hash, BlockTransaction> removed = new HashMap<>();
        for(Map.Entry<Sha256Hash, BlockTransaction> entry : transactions.entrySet()) {
            if(entry.getValue().getHeight() <= 0 && !outputTransactions.contains(entry.getKey())) {
                removed.put(entry.getKey(), entry.getValue());
            }
        }

        if(!removed.isEmpty()) {
            transactions.keySet().removeAll(removed.keySet());
            detachLabels(removed.values().stream(), detachedLabels, getLabelledAddressNodes(false));
        }

        return removed;
    }

    /**
     * Keeps the labels of transactions that were stored for this wallet and are not loaded, as no output of it refers to them, and removes the labels that were kept
     * for their outputs, other than where a label was taken from the address paid. The addresses of the wallet are those that were stored with it.
     *
     * @param unusedTransactions the transactions, read as each is reached
     * @param detachedLabels the labels kept for the wallet, as stored
     * @return whether the labels were changed
     */
    public boolean detachLabels(Stream<BlockTransaction> unusedTransactions, Map<String, String> detachedLabels) {
        return detachLabels(unusedTransactions, detachedLabels, getLabelledAddressNodes(true));
    }

    private boolean detachLabels(Stream<BlockTransaction> removedTransactions, Map<String, String> detachedLabels, Map<Script, WalletNode> labelledAddressNodes) {
        boolean changed = false;
        for(Iterator<BlockTransaction> iter = removedTransactions.iterator(); iter.hasNext(); ) {
            BlockTransaction blkTx = iter.next();
            List<WalletNode> paidNodes = Collections.emptyList();
            if(labelledAddressNodes != null && blkTx.getTransaction() != null) {
                paidNodes = blkTx.getTransaction().getOutputs().stream().map(txOutput -> labelledAddressNodes.get(txOutput.getScript())).toList();
            }

            //A transaction without a label takes that of the first labelled address paying it to return, so its label is taken from them only where they all have it
            String label = blkTx.getLabel();
            if(label != null && !label.isEmpty() && !paidNodes.stream().filter(Objects::nonNull).map(WalletNode::getLabel).collect(Collectors.toSet()).equals(Set.of(label))) {
                changed |= !label.equals(detachedLabels.put(blkTx.getHashAsString(), label));
            }

            for(int i = 0; i < paidNodes.size(); i++) {
                String outputLabel = detachedLabels.get(blkTx.getHashAsString() + "<" + i);
                if(outputLabel != null && paidNodes.get(i) != null && paidNodes.get(i).isLabelFromAddress(outputLabel)) {
                    detachedLabels.remove(blkTx.getHashAsString() + "<" + i);
                    changed = true;
                }
            }
        }

        return changed;
    }

    /**
     * The labelled addresses of this wallet by output script, or null where they are to be those stored with it and the address of one was not.
     */
    private Map<Script, WalletNode> getLabelledAddressNodes(boolean stored) {
        Map<Script, WalletNode> labelledAddressNodes = new HashMap<>();
        for(WalletNode purposeNode : purposeNodes) {
            for(WalletNode addressNode : purposeNode.getChildren()) {
                if(addressNode.getLabel() != null && !addressNode.getLabel().isEmpty()) {
                    if(stored && addressNode.getAddressData() == null) {
                        return null;
                    }

                    labelledAddressNodes.put(addressNode.getOutputScript(), addressNode);
                }
            }
        }

        return labelledAddressNodes;
    }

    /**
     * The transactions the outputs of this wallet refer to, each as the transaction that pays an output or the transaction that spends it
     */
    public Set<Sha256Hash> getOutputTransactionHashes() {
        Set<Sha256Hash> hashes = new HashSet<>();
        for(WalletNode purposeNode : purposeNodes) {
            List<WalletNode> nodes = new ArrayList<>(purposeNode.getChildren());
            nodes.add(purposeNode);
            for(WalletNode node : nodes) {
                synchronized(node) {
                    for(BlockTransactionHashIndex output : node.getTransactionOutputs()) {
                        hashes.add(output.getHash());
                        if(output.isSpent()) {
                            hashes.add(output.getSpentBy().getHash());
                        }
                    }
                }
            }
        }

        return hashes;
    }

    public Map<String, String> getDetachedLabels() {
        return detachedLabels;
    }

    public WalletConfig getWalletConfig() {
        return walletConfig;
    }

    public WalletConfig getMasterWalletConfig() {
        if(!isMasterWallet()) {
            return getMasterWallet().getMasterWalletConfig();
        }

        if(walletConfig == null) {
            walletConfig = new WalletConfig();
        }

        return walletConfig;
    }

    public void setWalletConfig(WalletConfig walletConfig) {
        this.walletConfig = walletConfig;
    }

    public Map<TableType, WalletTable> getWalletTables() {
        return walletTables;
    }

    public WalletTable getWalletTable(TableType tableType) {
        return walletTables.get(tableType);
    }

    public SilentPaymentAddress getSilentPaymentAddress(Address address) {
        return resolveMasterWallet().silentPaymentAddresses.get(address);
    }

    public void addSilentPaymentAddress(Address address, SilentPaymentAddress silentPaymentAddress) {
        resolveMasterWallet().silentPaymentAddresses.put(address, silentPaymentAddress);
    }

    public Map<Address, SilentPaymentAddress> getSilentPaymentAddresses() {
        return resolveMasterWallet().silentPaymentAddresses;
    }

    public void clearSilentPaymentAddress(Address address) {
        resolveMasterWallet().silentPaymentAddresses.remove(address);
    }

    public String getExternalOutputLabel(HashIndex output) {
        return resolveMasterWallet().externalOutputLabels.get(output);
    }

    public void setExternalOutputLabel(HashIndex output, String label) {
        if(label == null || label.isBlank()) {
            resolveMasterWallet().externalOutputLabels.remove(output);
        } else {
            resolveMasterWallet().externalOutputLabels.put(output, label);
        }
    }

    public Map<HashIndex, String> getExternalOutputLabels() {
        return resolveMasterWallet().externalOutputLabels;
    }

    public FiatRate getFiatRate(Sha256Hash txid, Currency currency) {
        return getFiatRates().get(new FiatRate.Key(txid, currency));
    }

    public void setFiatRate(Sha256Hash txid, Currency currency, FiatRate fiatRate) {
        if(fiatRate == null) {
            removeFiatRate(txid, currency);
        } else {
            getFiatRates().put(new FiatRate.Key(txid, currency), fiatRate);
        }
    }

    public void removeFiatRate(Sha256Hash txid, Currency currency) {
        getFiatRates().remove(new FiatRate.Key(txid, currency));
    }

    /**
     * The rate recorded for a transaction is the price of bitcoin at the time, whichever account it is viewed from.
     * The rates are therefore those of the master wallet, for an account as well as for a nested wallet.
     */
    public Map<FiatRate.Key, FiatRate> getFiatRates() {
        return (isMasterWallet() ? this : getMasterWallet()).fiatRates;
    }

    public boolean isSilentPaymentsTransaction(BlockTransaction blockTransaction) {
        return blockTransaction.getTransaction().getOutputs().stream().map(output -> output.getScript().getToAddress())
                .filter(Objects::nonNull).anyMatch(address -> getSilentPaymentAddress(address) != null);
    }

    public boolean isSafeToAddInputsOrOutputs(BlockTransaction blockTransaction) {
        //Silent payments transactions should always signal RBF disabled as adding inputs or other silent payments outputs in the replacement tx can ~burn coins
        //If we are ignoring the RBF flag due to mempoolfullrbf, determine if it's safe to add inputs or outputs
        return blockTransaction.getTransaction().isReplaceByFee() || isSilentPaymentsTransaction(blockTransaction) || !canSendSilentPayments()
                || !SilentPaymentUtils.containsTaprootOutput(blockTransaction.getTransaction());
    }

    public MixConfig getMixConfig() {
        return mixConfig;
    }

    public MixConfig getMasterMixConfig() {
        if(!isMasterWallet()) {
            return getMasterWallet().getMasterMixConfig();
        }

        if(mixConfig == null) {
            mixConfig = new MixConfig();
        }

        return mixConfig;
    }

    public void setMixConfig(MixConfig mixConfig) {
        this.mixConfig = mixConfig;
    }

    public UtxoMixData getUtxoMixData(BlockTransactionHashIndex utxo) {
        return getUtxoMixData(Sha256Hash.of(utxo.toString().getBytes(StandardCharsets.UTF_8)));
    }

    public UtxoMixData getUtxoMixData(Sha256Hash utxoKey) {
        return utxoMixes.get(utxoKey);
    }

    public Map<Sha256Hash, UtxoMixData> getUtxoMixes() {
        return utxoMixes;
    }

    public Integer getStoredBlockHeight() {
        return storedBlockHeight;
    }

    public void setStoredBlockHeight(Integer storedBlockHeight) {
        this.storedBlockHeight = storedBlockHeight;
    }

    public Integer gapLimit() {
        return gapLimit;
    }

    public int getGapLimit() {
        return policyType == PolicyType.SINGLE_SP ? 0 : (gapLimit == null ? DEFAULT_LOOKAHEAD : gapLimit);
    }

    public void gapLimit(Integer gapLimit) {
        this.gapLimit = gapLimit;
    }

    public void setGapLimit(int gapLimit) {
        this.gapLimit = gapLimit;
    }

    public Integer getWatchLast() {
        return watchLast;
    }

    public void setWatchLast(Integer watchLast) {
        this.watchLast = watchLast;
    }

    public Date getBirthDate() {
        return birthDate;
    }

    public void setBirthDate(Date birthDate) {
        this.birthDate = birthDate;
    }

    public Integer getBirthHeight() {
        return birthHeight;
    }

    public void setBirthHeight(Integer birthHeight) {
        this.birthHeight = birthHeight;
    }

    public int getNeededScanStart() {
        if(storedBlockHeight != null && storedBlockHeight > 0) {
            return Math.max(0, storedBlockHeight - BlockTransactionHash.BLOCKS_TO_FULLY_CONFIRM);
        }
        if(birthHeight != null) {
            return Math.max(0, birthHeight - BlockTransactionHash.BLOCKS_TO_FULLY_CONFIRM);
        }
        if(birthDate != null) {
            return (int)(birthDate.getTime() / 1000L);
        }

        return 0;
    }

    public boolean isMasterWallet() {
        return masterWallet == null;
    }

    public Wallet getMasterWallet() {
        return masterWallet;
    }

    public void setMasterWallet(Wallet masterWallet) {
        this.masterWallet = masterWallet;
    }

    public Wallet resolveMasterWallet() {
        return isNested() ? getMasterWallet() : this;
    }

    public Wallet getChildWallet(String name) {
        return childWallets.stream().filter(wallet -> wallet.getName().equals(name)).findFirst().orElse(null);
    }

    public List<Wallet> getChildWallets() {
        return childWallets;
    }

    public void setChildWallets(List<Wallet> childWallets) {
        this.childWallets = childWallets;
    }

    public TreeSet<WalletNode> getPurposeNodes() {
        return purposeNodes;
    }

    public synchronized WalletNode getNode(KeyPurpose keyPurpose) {
        WalletNode purposeNode;
        Optional<WalletNode> optionalPurposeNode = purposeNodes.stream().filter(node -> node.getKeyPurpose().equals(keyPurpose)).findFirst();
        if(optionalPurposeNode.isEmpty()) {
            purposeNode = new WalletNode(this, keyPurpose);
            purposeNodes.add(purposeNode);
        } else {
            purposeNode = optionalPurposeNode.get();
        }

        purposeNode.fillToIndex(this, getLookAheadIndex(purposeNode));
        return purposeNode;
    }

    public int getLookAheadIndex(WalletNode node) {
        int lookAheadIndex = getGapLimit() - 1;
        Integer highestUsed = node.getHighestUsedIndex();
        if(highestUsed != null) {
            lookAheadIndex = highestUsed + getGapLimit();
        }

        return lookAheadIndex;
    }

    public WalletNode getFreshNode(KeyPurpose keyPurpose) {
        return getFreshNode(keyPurpose, null);
    }

    public WalletNode getFreshNode(KeyPurpose keyPurpose, WalletNode current) {
        int index = 0;

        WalletNode node = getNode(keyPurpose);
        Integer highestUsed = node.getHighestUsedIndex();
        if(highestUsed != null) {
            index = highestUsed + 1;
        }

        if(current != null && current.getIndex() >= index) {
            index = current.getIndex() + 1;
        }

        if(index >= node.getChildren().size()) {
            node.fillToIndex(this, index);
        }

        for(WalletNode childNode : node.getChildren()) {
            if(childNode.getIndex() == index) {
                return childNode;
            }
        }

        throw new IllegalStateException("Could not fill nodes to index " + index);
    }

    public ECKey getPubKey(WalletNode node) {
        if(policyType == PolicyType.MULTI_HD) {
            throw new IllegalStateException("Attempting to retrieve a single key for a multisig policy wallet");
        }

        Keystore keystore = getKeystores().get(0);
        return keystore.getPubKey(node);
    }

    public List<ECKey> getPubKeys(WalletNode node) {
        if(policyType == PolicyType.SINGLE_HD || policyType == PolicyType.SINGLE_SP) {
            throw new IllegalStateException("Attempting to retrieve multiple keys for a singlesig policy wallet");
        }

        return getKeystores().stream().map(keystore -> keystore.getPubKey(node)).collect(Collectors.toList());
    }

    public Address getAddress(WalletNode node) {
        if(policyType == PolicyType.SINGLE_HD || policyType == PolicyType.SINGLE_SP) {
            ECKey pubKey = node.getPubKey();
            return scriptType.getAddress(policyType, pubKey);
        } else if(policyType == PolicyType.MULTI_HD) {
            List<ECKey> pubKeys = node.getPubKeys();
            Script script = ScriptType.MULTISIG.getOutputScript(defaultPolicy.getNumSignaturesRequired(), pubKeys);
            return scriptType.getAddress(script);
        } else {
            throw new UnsupportedOperationException("Cannot determine addresses for custom policies");
        }
    }

    public Script getOutputScript(WalletNode node) {
        if(policyType == PolicyType.SINGLE_HD || policyType == PolicyType.SINGLE_SP) {
            ECKey pubKey = node.getPubKey();
            return scriptType.getOutputScript(policyType, pubKey);
        } else if(policyType == PolicyType.MULTI_HD) {
            List<ECKey> pubKeys = node.getPubKeys();
            Script script = ScriptType.MULTISIG.getOutputScript(defaultPolicy.getNumSignaturesRequired(), pubKeys);
            return scriptType.getOutputScript(script);
        } else {
            throw new UnsupportedOperationException("Cannot determine output script for custom policies");
        }
    }

    public String getOutputDescriptor(WalletNode node) {
        if(policyType == PolicyType.SINGLE_HD || policyType == PolicyType.SINGLE_SP) {
            ECKey pubKey = node.getPubKey();
            return scriptType.getOutputDescriptor(policyType, pubKey);
        } else if(policyType == PolicyType.MULTI_HD) {
            List<ECKey> pubKeys = node.getPubKeys();
            Script script = ScriptType.MULTISIG.getOutputScript(defaultPolicy.getNumSignaturesRequired(), pubKeys);
            return scriptType.getOutputDescriptor(script);
        } else {
            throw new UnsupportedOperationException("Cannot determine output descriptor for custom policies");
        }
    }

    public List<KeyPurpose> getWalletKeyPurposes() {
        return isBip47() ? List.of(KeyPurpose.RECEIVE) : KeyPurpose.DEFAULT_PURPOSES;
    }

    public KeyPurpose getChangeKeyPurpose() {
        return isBip47() ? KeyPurpose.RECEIVE : KeyPurpose.CHANGE;
    }

    public Map<WalletNode, Set<BlockTransactionHashIndex>> getWalletNodes() {
        Map<WalletNode, Set<BlockTransactionHashIndex>> walletNodes = new LinkedHashMap<>();
        for(KeyPurpose keyPurpose : KeyPurpose.DEFAULT_PURPOSES) {
            getNode(keyPurpose).getChildren().forEach(childNode -> walletNodes.put(childNode, childNode.getTransactionOutputs()));
        }

        return walletNodes;
    }

    public boolean isWalletAddress(Address address) {
        return getWalletAddresses().containsKey(address);
    }

    public Map<Address, WalletNode> getWalletAddresses() {
        Map<Address, WalletNode> walletAddresses = new LinkedHashMap<>();
        for(KeyPurpose keyPurpose : getWalletKeyPurposes()) {
            getWalletAddresses(walletAddresses, getNode(keyPurpose));
        }

        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.isNested()) {
                for(KeyPurpose keyPurpose : childWallet.getWalletKeyPurposes()) {
                    getWalletAddresses(walletAddresses, childWallet.getNode(keyPurpose));
                }
            }
        }

        return walletAddresses;
    }

    private void getWalletAddresses(Map<Address, WalletNode> walletAddresses, WalletNode purposeNode) {
        for(WalletNode addressNode : purposeNode.getChildren()) {
            walletAddresses.put(addressNode.getAddress(), addressNode);
        }
    }

    public boolean isWalletOutputScript(Script outputScript) {
        return getWalletOutputScripts().containsKey(outputScript);
    }

    public Map<Script, WalletNode> getWalletOutputScripts() {
        return getWalletOutputScripts(getWalletKeyPurposes());
    }

    public Map<Script, WalletNode> getWalletOutputScripts(KeyPurpose keyPurpose) {
        if(!getWalletKeyPurposes().contains(keyPurpose)) {
            return Collections.emptyMap();
        }

        return getWalletOutputScripts(List.of(keyPurpose));
    }

    private Map<Script, WalletNode> getWalletOutputScripts(List<KeyPurpose> keyPurposes) {
        Map<Script, WalletNode> walletOutputScripts = new LinkedHashMap<>();
        for(KeyPurpose keyPurpose : keyPurposes) {
            getWalletOutputScripts(walletOutputScripts, getNode(keyPurpose));
        }

        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.isNested()) {
                for(KeyPurpose keyPurpose : childWallet.getWalletKeyPurposes()) {
                    if(keyPurposes.contains(keyPurpose)) {
                        getWalletOutputScripts(walletOutputScripts, childWallet.getNode(keyPurpose));
                    }
                }
            }
        }

        return walletOutputScripts;
    }

    private void getWalletOutputScripts(Map<Script, WalletNode> walletOutputScripts, WalletNode purposeNode) {
        for(WalletNode addressNode : purposeNode.getChildren()) {
            walletOutputScripts.put(addressNode.getOutputScript(), addressNode);
        }
    }

    public boolean isWalletTxo(TransactionInput txInput) {
        return isWalletTxo(txInput.getOutpoint().getHash(), txInput.getOutpoint().getIndex());
    }

    public boolean isWalletTxo(TransactionOutput txOutput) {
        return isWalletTxo(txOutput.getHash(), txOutput.getIndex());
    }

    private boolean isWalletTxo(Sha256Hash hash, long index) {
        //Check the outputs of each node directly rather than building a sorted map of every wallet txo for each call
        for(KeyPurpose keyPurpose : getWalletKeyPurposes()) {
            if(isNodeTxo(getNode(keyPurpose), hash, index)) {
                return true;
            }
        }

        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.isNested()) {
                for(KeyPurpose keyPurpose : childWallet.getWalletKeyPurposes()) {
                    if(isNodeTxo(childWallet.getNode(keyPurpose), hash, index)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private static boolean isNodeTxo(WalletNode purposeNode, Sha256Hash hash, long index) {
        for(WalletNode addressNode : purposeNode.getChildren()) {
            for(BlockTransactionHashIndex txo : addressNode.getTransactionOutputs()) {
                if(txo.getIndex() == index && txo.getHash().equals(hash)) {
                    return true;
                }
            }
        }

        return false;
    }

    public boolean isWalletTxo(BlockTransactionHashIndex txo) {
        return getWalletTxos().containsKey(txo);
    }

    public Map<BlockTransactionHashIndex, WalletNode> getWalletTxos() {
        Map<BlockTransactionHashIndex, WalletNode> walletTxos = new TreeMap<>();
        for(KeyPurpose keyPurpose : getWalletKeyPurposes()) {
            getWalletTxos(walletTxos, getNode(keyPurpose));
        }

        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.isNested()) {
                for(KeyPurpose keyPurpose : childWallet.getWalletKeyPurposes()) {
                    getWalletTxos(walletTxos, childWallet.getNode(keyPurpose));
                }
            }
        }

        return walletTxos;
    }

    private void getWalletTxos(Map<BlockTransactionHashIndex, WalletNode> walletTxos, WalletNode purposeNode) {
        for(WalletNode addressNode : purposeNode.getChildren()) {
            for(BlockTransactionHashIndex txo : addressNode.getTransactionOutputs()) {
                walletTxos.put(txo, addressNode);
            }
        }
    }

    public Map<BlockTransactionHashIndex, WalletNode> getWalletUtxos() {
        return getWalletTxos(List.of(new SpentTxoFilter()));
    }

    public Map<BlockTransactionHashIndex, WalletNode> getSpendableUtxos() {
        return getWalletTxos(List.of(new SpentTxoFilter(), new FrozenTxoFilter(), new CoinbaseTxoFilter(this)));
    }

    public Map<BlockTransactionHashIndex, WalletNode> getSpendableUtxos(BlockTransaction replacedTransaction) {
        return getWalletTxos(List.of(new SpentTxoFilter(replacedTransaction == null ? null : replacedTransaction.getHash()), new FrozenTxoFilter(), new CoinbaseTxoFilter(this)));
    }

    public Map<BlockTransactionHashIndex, WalletNode> getWalletTxos(Collection<TxoFilter> txoFilters) {
        Map<BlockTransactionHashIndex, WalletNode> walletTxos = new TreeMap<>();
        for(KeyPurpose keyPurpose : getWalletKeyPurposes()) {
            getWalletTxos(walletTxos, getNode(keyPurpose), txoFilters);
        }

        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.isNested()) {
                for(KeyPurpose keyPurpose : childWallet.getWalletKeyPurposes()) {
                    getWalletTxos(walletTxos, childWallet.getNode(keyPurpose), txoFilters);
                }
            }
        }

        return walletTxos;
    }

    private void getWalletTxos(Map<BlockTransactionHashIndex, WalletNode> walletTxos, WalletNode purposeNode, Collection<TxoFilter> txoFilters) {
        for(WalletNode addressNode : purposeNode.getChildren()) {
            for(BlockTransactionHashIndex utxo : addressNode.getTransactionOutputs(txoFilters)) {
                walletTxos.put(utxo, addressNode);
            }
        }
    }

    public boolean hasTransactions() {
        if(!transactions.isEmpty()) {
            return true;
        }

        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.isNested()) {
                if(!childWallet.transactions.isEmpty()) {
                    return true;
                }
            }
        }

        return false;
    }

    public BlockTransaction getWalletTransaction(Sha256Hash txid) {
        BlockTransaction blockTransaction = transactions.get(txid);
        if(blockTransaction != null) {
            return blockTransaction;
        }

        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.isNested()) {
                blockTransaction = childWallet.transactions.get(txid);
                if(blockTransaction != null) {
                    return blockTransaction;
                }
            }
        }

        return null;
    }

    /**
     * Returns the txids of the unconfirmed wallet transactions descending from the given transaction, which are replaced along with it
     *
     * @param txid the transaction to be replaced
     * @return the txids of its unconfirmed descendants, including those not held by the wallet
     */
    public Set<Sha256Hash> getUnconfirmedDescendantTxids(Sha256Hash txid) {
        Map<Sha256Hash, Set<Sha256Hash>> childTxids = new HashMap<>();
        for(BlockTransactionHashIndex txo : getWalletTxos().keySet()) {
            if(txo.getSpentBy() != null) {
                childTxids.computeIfAbsent(txo.getHash(), parentTxid -> new LinkedHashSet<>()).add(txo.getSpentBy().getHash());
            }
        }
        //A descendant may spend an output that does not belong to the wallet, where it pays the wallet in turn
        for(BlockTransaction blockTransaction : getWalletTransactions().values()) {
            if(blockTransaction.getHeight() <= 0) {
                for(HashIndex spending : blockTransaction.getSpending()) {
                    childTxids.computeIfAbsent(spending.getHash(), parentTxid -> new LinkedHashSet<>()).add(blockTransaction.getHash());
                }
            }
        }

        Set<Sha256Hash> descendantTxids = new LinkedHashSet<>();
        Deque<Sha256Hash> parentTxids = new ArrayDeque<>(List.of(txid));
        while(!parentTxids.isEmpty()) {
            for(Sha256Hash childTxid : childTxids.getOrDefault(parentTxids.pop(), Collections.emptySet())) {
                BlockTransaction child = getWalletTransaction(childTxid);
                if((child == null || child.getHeight() <= 0) && descendantTxids.add(childTxid)) {
                    parentTxids.push(childTxid);
                }
            }
        }

        return descendantTxids;
    }

    public Map<Sha256Hash, BlockTransaction> getWalletTransactions() {
        Map<Sha256Hash, BlockTransaction> allTransactions = new HashMap<>(transactions);
        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.isNested()) {
                allTransactions.putAll(childWallet.transactions);
            }
        }

        return allTransactions;
    }

    /**
     * Determines the dust threshold for creating a new change output in this wallet.
     *
     * @param output  The output under consideration
     * @param feeRate The fee rate for the transaction creating the change UTXO
     * @return the minimum viable value than the provided change output must have in order to not be dust
     */
    public long getDustThreshold(TransactionOutput output, Double feeRate) {
        //What an input of this wallet costs to spend, but never less than the threshold of the nodes relaying the output, which do not consider it
        return Math.max(getFee(output, feeRate, Transaction.DUST_RELAY_TX_FEE), ScriptType.getType(output.getScript()).getDustThreshold(output, feeRate));
    }

    /**
     * Determines the minimum incremental fee necessary to pay for added the provided output to a transaction
     * This is done by calculating the sum of multiplying the size of the output at the current fee rate,
     * and the size of the input needed to spend it in future at the long term fee rate
     *
     * @param output          The output to be added
     * @param feeRate         The transaction's fee rate
     * @param longTermFeeRate The long term minimum fee rate
     * @return The fee that adding this output would add
     */
    public long getFee(TransactionOutput output, Double feeRate, Double longTermFeeRate) {
        //Start with length of output
        int outputVbytes = output.getLength();
        //Add length of spending input (with or without discount depending on script type)
        int inputVbytes = getInputVbytes();

        //Return fee rate in sats/vbyte multiplied by the calculated output and input vByte lengths
        return (long)(feeRate * outputVbytes + longTermFeeRate * inputVbytes);
    }

    /**
     * Determines the fee for a transaction from this wallet that has one output and no inputs
     *
     * @param payments The payment details to create the output to send to
     * @return The determined fee
     */
    public long getNoInputsFee(List<Payment> payments, Double feeRate) {
        return (long)Math.ceil((double)getNoInputsWeightUnits(payments) * feeRate / (double)WITNESS_SCALE_FACTOR);
    }

    /**
     * Determines the weight units for a transaction from this wallet that has one output and no inputs
     *
     * @param payments The payment details to create the output to send to
     * @return The determined weight units
     */
    public int getNoInputsWeightUnits(List<Payment> payments) {
        Transaction transaction = new Transaction();
        if(Arrays.asList(ScriptType.WITNESS_TYPES).contains(getScriptType())) {
            transaction.setSegwitFlag(Transaction.DEFAULT_SEGWIT_FLAG);
        }
        for(Payment payment : payments) {
            transaction.addOutput(payment.getAmount(), payment.getAddress());
        }
        return transaction.getWeightUnits();
    }

    /**
     * Return the number of vBytes required for an input created by this wallet.
     *
     * @return the number of vBytes
     */
    public int getInputVbytes() {
        return (int)Math.ceil((double)getInputWeightUnits() / (double)WITNESS_SCALE_FACTOR);
    }

    /**
     * Return the number of weight units required for an input created by this wallet.
     *
     * @return the number of weight units (WU)
     */
    public int getInputWeightUnits() {
        //Estimate assuming an input spending from the parent receive node - it does not matter this node has no real utxos
        WalletNode receiveNode = new WalletNode(this, KeyPurpose.RECEIVE);

        Transaction transaction = new Transaction();
        TransactionOutput prevTxOut = transaction.addOutput(1L, receiveNode.getAddress());

        TransactionInput txInput = null;
        if(getPolicyType().equals(PolicyType.SINGLE_HD) || getPolicyType().equals(PolicyType.SINGLE_SP)) {
            ECKey pubKey = receiveNode.getPubKey();
            TransactionSignature signature = TransactionSignature.dummy(getScriptType().getSignatureType());
            txInput = getScriptType().addSpendingInput(getPolicyType(), transaction, prevTxOut, pubKey, signature);
        } else if(getPolicyType().equals(PolicyType.MULTI_HD)) {
            List<ECKey> pubKeys = receiveNode.getPubKeys();
            int threshold = getDefaultPolicy().getNumSignaturesRequired();
            Map<ECKey, TransactionSignature> pubKeySignatures = new TreeMap<>(new ECKey.LexicographicECKeyComparator());
            for(int i = 0; i < pubKeys.size(); i++) {
                pubKeySignatures.put(pubKeys.get(i), i < threshold ? TransactionSignature.dummy(getScriptType().getSignatureType()) : null);
            }
            txInput = getScriptType().addMultisigSpendingInput(getPolicyType(), transaction, prevTxOut, threshold, pubKeySignatures);
        }

        assert txInput != null;
        int wu = txInput.getLength() * WITNESS_SCALE_FACTOR;
        if(txInput.hasWitness()) {
            wu += txInput.getWitness().getLength();
        }

        return wu;
    }

    public long getCostOfChange(double feeRate, double longTermFeeRate) {
        WalletNode changeNode = getNode(KeyPurpose.CHANGE);
        TransactionOutput changeOutput = new TransactionOutput(new Transaction(), 1L, changeNode.getOutputScript());
        return getFee(changeOutput, feeRate, longTermFeeRate);
    }

    public WalletTransaction createWalletTransaction(TransactionParameters params) throws InsufficientFundsException {
        long totalPaymentAmount = params.getTotalPaymentAmount();
        Map<BlockTransactionHashIndex, WalletNode> availableTxos = getWalletTxos(params.txoFilters());
        long totalAvailableValue = availableTxos.keySet().stream().mapToLong(BlockTransactionHashIndex::getValue).sum();

        if(params.fee() != null && params.feeRate() != params.minRelayFeeRate()) {
            throw new IllegalArgumentException("Use an input fee rate equal to the min relay rate when using a defined fee amount so UTXO selectors overestimate effective value");
        }

        long maxSpendableAmt = getMaxSpendable(params.getPaymentAddresses(), params.feeRate(), availableTxos);
        if(maxSpendableAmt < 0) {
            throw new InsufficientFundsException("Not enough combined value in all available UTXOs to send a transaction to the provided addresses at this fee rate");
        }

        //When a user fee is set, we can calculate the fees to spend all UTXOs because we assume all UTXOs are spendable at a fee rate of 1 sat/vB
        //We can then add the user set fee less this amount as a "phantom payment amount" to the value required to find (which cannot include transaction fees)
        long valueRequiredAmt = totalPaymentAmount + (params.fee() != null ? params.fee() - (totalAvailableValue - maxSpendableAmt) : 0);
        if(maxSpendableAmt < valueRequiredAmt) {
            throw new InsufficientFundsException("Not enough combined value in all available UTXOs to send a transaction to send the provided payments at the user set fee" + (params.fee() == null ? " rate" : ""));
        }

        WalletTransaction noChangeTransaction = null;
        while(true) {
            List<Map<BlockTransactionHashIndex, WalletNode>> selectedUtxoSets;
            try {
                selectedUtxoSets = selectInputSets(params, availableTxos, valueRequiredAmt);
            } catch(InsufficientFundsException e) {
                //Inputs that were enough to make the payments without change are not short of funds because none could be added to make the change worth creating
                if(noChangeTransaction != null) {
                    return noChangeTransaction;
                }

                throw e;
            }
            Map<BlockTransactionHashIndex, WalletNode> selectedUtxos = new LinkedHashMap<>();
            selectedUtxoSets.forEach(selectedUtxos::putAll);
            long totalSelectedAmt = selectedUtxos.keySet().stream().mapToLong(BlockTransactionHashIndex::getValue).sum();
            int numSets = selectedUtxoSets.size();
            List<Payment> txPayments = new ArrayList<>(params.payments());
            List<WalletTransaction.Output> outputs = new ArrayList<>();
            Set<WalletNode> txExcludedChangeNodes = new HashSet<>(params.excludedChangeNodes());
            long sequence = params.allowRbf() ? TransactionInput.SEQUENCE_RBF_ENABLED : TransactionInput.SEQUENCE_RBF_DISABLED;

            Transaction transaction = new Transaction();
            transaction.setVersion(2);
            if(params.currentBlockHeight() != null) {
                transaction.setLocktime(params.currentBlockHeight().longValue());
            }

            //Add inputs
            for(Map.Entry<BlockTransactionHashIndex, WalletNode> selectedUtxo : selectedUtxos.entrySet()) {
                Transaction prevTx = getWalletTransaction(selectedUtxo.getKey().getHash()).getTransaction();
                TransactionOutput prevTxOut = prevTx.getOutputs().get((int)selectedUtxo.getKey().getIndex());
                TransactionInput txInput = addDummySpendingInput(transaction, selectedUtxo.getValue(), prevTxOut);
                txInput.setSequenceNumber(sequence);
            }

            if(getScriptType() == P2TR && params.currentBlockHeight() != null && sequence != TransactionInput.SEQUENCE_RBF_DISABLED) {
                applySequenceAntiFeeSniping(transaction, selectedUtxos, params.currentBlockHeight());
            }

            for(int i = 1; i < numSets; i += 2) {
                Payment fakeMixPayment;
                Payment.Type type = Payment.Type.FAKE_MIX;
                if(policyType == PolicyType.SINGLE_SP) {
                    SilentPaymentAddress spChangeAddress = getSilentPaymentScanAddress().getChangeAddress().getSilentPaymentAddress();
                    fakeMixPayment = new SilentPayment(spChangeAddress, "(" + type.toDisplayString() + ")", totalPaymentAmount, false, type);
                } else {
                    WalletNode mixNode = getFreshNode(getChangeKeyPurpose());
                    txExcludedChangeNodes.add(mixNode);
                    fakeMixPayment = new WalletNodePayment(mixNode, ".." + mixNode + " (" + type.toDisplayString() + ")", totalPaymentAmount, false, type);
                }
                txPayments.add(fakeMixPayment);
            }

            //Add recipient outputs
            for(Payment payment : txPayments) {
                if(payment instanceof SilentPayment silentPayment) {
                    TransactionOutput output = transaction.addOutput(payment.getAmount(), new Script(new byte[0]));
                    if(policyType == PolicyType.SINGLE_SP && getSilentPaymentScanAddress().getSilentPaymentAddress().equals(silentPayment.getSilentPaymentAddress())) {
                        outputs.add(new WalletTransaction.SilentPaymentConsolidationOutput(output, silentPayment));
                    } else {
                        outputs.add(new WalletTransaction.SilentPaymentOutput(output, silentPayment));
                    }
                } else if(payment instanceof WalletNodePayment walletNodePayment) {
                    TransactionOutput output = transaction.addOutput(payment.getAmount(), payment.getAddress());
                    outputs.add(new WalletTransaction.ConsolidationOutput(output, walletNodePayment, payment.getAmount()));
                } else {
                    TransactionOutput output = transaction.addOutput(payment.getAmount(), payment.getAddress());
                    outputs.add(new WalletTransaction.PaymentOutput(output, payment));
                }
            }

            //Add OP_RETURNs
            for(byte[] opReturn : params.opReturns()) {
                TransactionOutput output = transaction.addOutput(0L, new Script(List.of(ScriptChunk.fromOpcode(ScriptOpCodes.OP_RETURN), ScriptChunk.fromData(opReturn))));
                outputs.add(new WalletTransaction.NonAddressOutput(output));
            }

            double noChangeVSize = WalletTransaction.getVirtualSize(transaction, outputs);
            long noChangeFeeRequiredAmt = params.getRequiredFeeAmount(noChangeVSize);

            //Add 1 satoshi to accommodate longer signatures when feeRate equals the current or common min relay fee to ensure fee is sufficient for maximum "relayability"
            if(params.isMinRelayRate()) {
                noChangeFeeRequiredAmt++;
            }

            //If sending all selected utxos, set the recipient amount to equal to total of those utxos less the no change fee
            long maxSendAmt = totalSelectedAmt - noChangeFeeRequiredAmt;

            Optional<Payment> optMaxPayment = params.getFirstSendMaxPayment();
            if(optMaxPayment.isPresent()) {
                Payment maxPayment = optMaxPayment.get();
                maxSendAmt = maxSendAmt - params.getTotalPaymentAmountLessExcluded(maxPayment);
                if(maxSendAmt > 0 && maxPayment.getAmount() != maxSendAmt) {
                    maxPayment.setAmount(maxSendAmt);
                    totalPaymentAmount = params.getTotalPaymentAmount();
                    continue;
                }
            }

            //Calculate what is left over from selected utxos after paying recipient
            long differenceAmt = totalSelectedAmt - totalPaymentAmount * numSets;

            //If insufficient fee, increase value required from inputs to include the fee and try again
            if(differenceAmt < noChangeFeeRequiredAmt) {
                valueRequiredAmt = totalSelectedAmt + 1;
                //If we haven't selected all UTXOs yet, don't require more than the max spendable amount
                if(valueRequiredAmt > maxSpendableAmt && transaction.getInputs().size() < availableTxos.size()) {
                    valueRequiredAmt = maxSpendableAmt;
                }

                continue;
            }

            //Determine if a change output is required by checking if its value exceeds both the cost of change and the relay dust threshold
            List<Long> setChangeAmts = getSetChangeAmounts(selectedUtxoSets, totalPaymentAmount, noChangeFeeRequiredAmt);
            double noChangeFeeRate = (params.fee() == null ? params.feeRate() : noChangeFeeRequiredAmt / noChangeVSize);
            TransactionOutput changeOutput = new TransactionOutput(transaction, setChangeAmts.getFirst(), getNode(KeyPurpose.CHANGE).getOutputScript());
            long costOfChangeAmt = getCostOfChange(noChangeFeeRate, params.longTermFeeRate());
            long dustThresholdAmt = getDustThreshold(changeOutput, Transaction.DUST_RELAY_TX_FEE);
            long minChangeAmt = Math.max(costOfChangeAmt, dustThresholdAmt);
            if(setChangeAmts.stream().allMatch(amt -> amt > minChangeAmt) || (numSets > 1 && differenceAmt / noChangeVSize > noChangeFeeRate * 2)) {
                //Change output is required, determine new fee once change output has been added
                double changeVSize = noChangeVSize + changeOutput.getLength() * numSets;
                long changeFeeRequiredAmt = params.getRequiredFeeAmount(changeVSize);
                if(params.isMinRelayRate()) {
                    changeFeeRequiredAmt++;
                }
                while(changeFeeRequiredAmt % numSets > 0) {
                    changeFeeRequiredAmt++;
                }

                setChangeAmts = getSetChangeAmounts(selectedUtxoSets, totalPaymentAmount, changeFeeRequiredAmt);
                if(setChangeAmts.stream().anyMatch(amt -> amt < minChangeAmt)) {
                    //The new fee has meant that one of the change outputs is now dust. We pay too high a fee without change, but change is dust when added.
                    if(numSets > 1 && differenceAmt / changeVSize < noChangeFeeRate * 2) {
                        //Maximize privacy. Pay a higher fee to keep multiple output sets, up to twice that of the transaction with change.
                        return new WalletTransaction(this, transaction, params.utxoSelectors(), selectedUtxoSets, txPayments, outputs, differenceAmt);
                    } else {
                        //Maxmize efficiency. Increase value required from inputs and try again.
                        if(numSets == 1 && noChangeTransaction == null) {
                            //Should no more inputs be found, this is sent without change. A single set leaves less than the smallest change worth creating and
                            //the fee for adding it, and the fewest inputs leave the least. Several sets can leave any amount, so are not sent this way
                            noChangeTransaction = new WalletTransaction(this, transaction, params.utxoSelectors(), selectedUtxoSets, txPayments, outputs, differenceAmt);
                        }

                        valueRequiredAmt = totalSelectedAmt + 1;
                        continue;
                    }
                }

                //Add change output(s)
                Map<WalletNode, Long> changeMap = new LinkedHashMap<>();
                if(policyType == PolicyType.SINGLE_SP) {
                    SilentPaymentAddress spChangeAddress = getSilentPaymentScanAddress().getChangeAddress().getSilentPaymentAddress();
                    for(Long setChangeAmt : setChangeAmts) {
                        TransactionOutput output = transaction.addOutput(setChangeAmt, new Script(new byte[0]));
                        SilentPayment changeSilentPayment = new SilentPayment(spChangeAddress, null, setChangeAmt, false);
                        outputs.add(new WalletTransaction.SilentPaymentChangeOutput(output, changeSilentPayment));
                    }
                } else {
                    WalletNode changeNode = getFreshNode(getChangeKeyPurpose());
                    while(txExcludedChangeNodes.contains(changeNode)) {
                        changeNode = getFreshNode(getChangeKeyPurpose(), changeNode);
                    }
                    for(Long setChangeAmt : setChangeAmts) {
                        TransactionOutput output = transaction.addOutput(setChangeAmt, changeNode.getOutputScript());
                        outputs.add(new WalletTransaction.ChangeOutput(output, changeNode, setChangeAmt));
                        changeMap.put(changeNode, setChangeAmt);
                        changeNode = getFreshNode(getChangeKeyPurpose(), changeNode);
                    }
                }

                return new WalletTransaction(this, transaction, params.utxoSelectors(), selectedUtxoSets, txPayments, outputs, changeMap, changeFeeRequiredAmt);
            }

            return new WalletTransaction(this, transaction, params.utxoSelectors(), selectedUtxoSets, txPayments, outputs, differenceAmt);
        }
    }

    private void applySequenceAntiFeeSniping(Transaction transaction, Map<BlockTransactionHashIndex, WalletNode> selectedUtxos, int currentBlockHeight) {
        boolean locktime = SECURE_RANDOM.nextInt(2) == 0 || getScriptType() != P2TR
                || selectedUtxos.keySet().stream().anyMatch(utxo -> utxo.getConfirmations(currentBlockHeight) > 65535 || utxo.getConfirmations(currentBlockHeight) <= 0);

        if(locktime) {
            transaction.setLocktime(currentBlockHeight);
            if(SECURE_RANDOM.nextInt(10) == 0) {
                transaction.setLocktime(Math.max(0, currentBlockHeight - SECURE_RANDOM.nextInt(100)));
            }
        } else {
            transaction.setLocktime(0);
            int inputIndex = SECURE_RANDOM.nextInt(transaction.getInputs().size());
            TransactionInput txInput = transaction.getInputs().get(inputIndex);
            BlockTransactionHashIndex utxo = selectedUtxos.keySet().stream().filter(ref -> ref.getHash().equals(txInput.getOutpoint().getHash()) && ref.getIndex() == txInput.getOutpoint().getIndex()).findFirst().orElseThrow();
            txInput.setSequenceNumber(utxo.getConfirmations(currentBlockHeight));
            if(SECURE_RANDOM.nextInt(10) == 0) {
                txInput.setSequenceNumber(Math.max(1, txInput.getSequenceNumber() - SECURE_RANDOM.nextInt(100)));
            }
        }
    }

    private List<Long> getSetChangeAmounts(List<Map<BlockTransactionHashIndex, WalletNode>> selectedUtxoSets, long totalPaymentAmount, long feeRequiredAmt) {
        List<Long> changeAmts = new ArrayList<>();
        int numSets = selectedUtxoSets.size();
        for(Map<BlockTransactionHashIndex, WalletNode> selectedUtxoSet : selectedUtxoSets) {
            long setAmt = selectedUtxoSet.keySet().stream().mapToLong(BlockTransactionHashIndex::getValue).sum();
            long setChangeAmt = setAmt - (totalPaymentAmount + feeRequiredAmt / numSets);
            changeAmts.add(setChangeAmt);
        }

        return changeAmts;
    }

    public static TransactionInput addDummySpendingInput(Transaction transaction, WalletNode walletNode, TransactionOutput prevTxOut) {
        Wallet signingWallet = walletNode.getWallet();
        if(signingWallet.getPolicyType().equals(PolicyType.SINGLE_HD) || signingWallet.getPolicyType().equals(PolicyType.SINGLE_SP)) {
            ECKey pubKey = walletNode.getPubKey();
            return signingWallet.getScriptType().addSpendingInput(signingWallet.getPolicyType(), transaction, prevTxOut, pubKey, TransactionSignature.dummy(signingWallet.getScriptType().getSignatureType()));
        } else if(signingWallet.getPolicyType().equals(PolicyType.MULTI_HD)) {
            List<ECKey> pubKeys = walletNode.getPubKeys();
            int threshold = signingWallet.getDefaultPolicy().getNumSignaturesRequired();
            Map<ECKey, TransactionSignature> pubKeySignatures = new TreeMap<>(new ECKey.LexicographicECKeyComparator());
            for(int i = 0; i < pubKeys.size(); i++) {
                pubKeySignatures.put(pubKeys.get(i), i < threshold ? TransactionSignature.dummy(signingWallet.getScriptType().getSignatureType()) : null);
            }
            return signingWallet.getScriptType().addMultisigSpendingInput(signingWallet.getPolicyType(), transaction, prevTxOut, threshold, pubKeySignatures);
        } else {
            throw new UnsupportedOperationException("Cannot create transaction for policy type " + signingWallet.getPolicyType());
        }
    }

    private List<Map<BlockTransactionHashIndex, WalletNode>> selectInputSets(TransactionParameters params, Map<BlockTransactionHashIndex, WalletNode> availableTxos,
                                                                             Long targetValue) throws InsufficientFundsException {
        List<OutputGroup> utxoPool = getGroupedUtxos(params);

        List<OutputGroup.Filter> filters = new ArrayList<>();
        filters.add(new OutputGroup.Filter(1, 6, false));
        filters.add(new OutputGroup.Filter(1, 1, false));
        if(params.includeMempoolOutputs()) {
            filters.add(new OutputGroup.Filter(0, 0, false));
            filters.add(new OutputGroup.Filter(0, 0, true));
        } else {
            filters.add(new OutputGroup.Filter(1, 1, true));
        }

        if(params.containsSendMaxPayment()) {
            Collections.reverse(filters);
        }

        for(OutputGroup.Filter filter : filters) {
            List<OutputGroup> filteredPool = utxoPool.stream().filter(filter::isEligible).collect(Collectors.toList());

            for(UtxoSelector utxoSelector : params.utxoSelectors()) {
                List<Collection<BlockTransactionHashIndex>> selectedInputSets = utxoSelector.selectSets(targetValue, filteredPool);
                List<Map<BlockTransactionHashIndex, WalletNode>> selectedInputSetsList = new ArrayList<>();
                long total = 0;
                for(Collection<BlockTransactionHashIndex> selectedInputs : selectedInputSets) {
                    total += selectedInputs.stream().mapToLong(BlockTransactionHashIndex::getValue).sum();
                    Map<BlockTransactionHashIndex, WalletNode> selectedInputsMap = new LinkedHashMap<>();
                    List<BlockTransactionHashIndex> shuffledInputs = new ArrayList<>(selectedInputs);
                    if(utxoSelector.shuffleInputs()) {
                        Collections.shuffle(shuffledInputs, SECURE_RANDOM);
                    }
                    for(BlockTransactionHashIndex shuffledInput : shuffledInputs) {
                        selectedInputsMap.put(shuffledInput, availableTxos.get(shuffledInput));
                    }
                    selectedInputSetsList.add(selectedInputsMap);
                }

                if(total > targetValue * selectedInputSetsList.size()) {
                    return selectedInputSetsList;
                }
            }
        }

        throw new InsufficientFundsException("Not enough combined value in UTXOs for output value " + targetValue, targetValue);
    }

    public List<OutputGroup> getGroupedUtxos(TransactionParameters params) {
        return getGroupedUtxos(params.txoFilters(), params.feeRate(), params.longTermFeeRate(), params.groupByAddress());
    }

    public List<OutputGroup> getGroupedUtxos(List<TxoFilter> txoFilters, double feeRate, double longTermFeeRate, boolean groupByAddress) {
        List<OutputGroup> outputGroups = new ArrayList<>();
        Map<Sha256Hash, BlockTransaction> walletTransactions = getWalletTransactions();
        Map<BlockTransactionHashIndex, WalletNode> walletTxos = getWalletTxos();
        for(KeyPurpose keyPurpose : getWalletKeyPurposes()) {
            getGroupedUtxos(outputGroups, getNode(keyPurpose), txoFilters, walletTransactions, walletTxos, feeRate, longTermFeeRate, groupByAddress);
        }

        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.isNested()) {
                for(KeyPurpose keyPurpose : childWallet.getWalletKeyPurposes()) {
                    childWallet.getGroupedUtxos(outputGroups, childWallet.getNode(keyPurpose), txoFilters, walletTransactions, walletTxos, feeRate, longTermFeeRate, groupByAddress);
                }
            }
        }

        return outputGroups;
    }

    private void getGroupedUtxos(List<OutputGroup> outputGroups, WalletNode purposeNode, List<TxoFilter> txoFilters, Map<Sha256Hash, BlockTransaction> walletTransactions, Map<BlockTransactionHashIndex, WalletNode> walletTxos, double feeRate, double longTermFeeRate, boolean groupByAddress) {
        int inputWeightUnits = getInputWeightUnits();
        for(WalletNode addressNode : purposeNode.getChildren()) {
            OutputGroup outputGroup = null;
            for(BlockTransactionHashIndex utxo : addressNode.getTransactionOutputs(txoFilters)) {
                if(outputGroup == null || !groupByAddress) {
                    outputGroup = new OutputGroup(addressNode.getWallet().getScriptType(), getStoredBlockHeight(), inputWeightUnits, feeRate, longTermFeeRate);
                    outputGroups.add(outputGroup);
                }

                outputGroup.add(utxo, allInputsFromWallet(walletTransactions, walletTxos, utxo.getHash()), isNotificationChange(walletTransactions, utxo.getHash()));
            }
        }
    }

    /**
     * Determines if the provided wallet transaction was created from a purely internal transaction
     *
     * @param txId The txid
     * @return Whether the transaction was created entirely from inputs that reference outputs that belong to this wallet
     */
    public boolean allInputsFromWallet(Sha256Hash txId) {
        Map<Sha256Hash, BlockTransaction> allTransactions = getWalletTransactions();
        Map<BlockTransactionHashIndex, WalletNode> allTxos = getWalletTxos();
        return allInputsFromWallet(allTransactions, allTxos, txId);
    }

    public boolean allInputsFromWallet(Map<Sha256Hash, BlockTransaction> walletTransactions, Map<BlockTransactionHashIndex, WalletNode> walletTxos, Sha256Hash txId) {
        BlockTransaction utxoBlkTx = walletTransactions.get(txId);
        if(utxoBlkTx == null || utxoBlkTx.getTransaction() == null) {
            //Provided txId was not a wallet transaction
            return false;
        }

        for(int i = 0; i < utxoBlkTx.getTransaction().getInputs().size(); i++) {
            TransactionInput utxoTxInput = utxoBlkTx.getTransaction().getInputs().get(i);
            BlockTransaction prevBlkTx = walletTransactions.get(utxoTxInput.getOutpoint().getHash());
            if(prevBlkTx == null || prevBlkTx.getTransaction() == null || prevBlkTx.getTransaction().getOutputs().size() <= utxoTxInput.getOutpoint().getIndex()) {
                return false;
            }

            int index = (int)utxoTxInput.getOutpoint().getIndex();
            TransactionOutput prevTxOut = prevBlkTx.getTransaction().getOutputs().get(index);
            BlockTransactionHashIndex spendingTXI = new BlockTransactionHashIndex(utxoBlkTx.getHash(), utxoBlkTx.getHeight(), utxoBlkTx.getDate(), utxoBlkTx.getFee(), i, prevTxOut.getValue());
            BlockTransactionHashIndex spentTXO = new BlockTransactionHashIndex(prevBlkTx.getHash(), prevBlkTx.getHeight(), prevBlkTx.getDate(), prevBlkTx.getFee(), index, prevTxOut.getValue(), spendingTXI);
            if(!walletTxos.containsKey(spentTXO)) {
                return false;
            }
        }

        return true;
    }

    private boolean isNotificationChange(Map<Sha256Hash, BlockTransaction> walletTransactions, Sha256Hash txId) {
        BlockTransaction utxoBlkTx = walletTransactions.get(txId);
        if(utxoBlkTx == null || utxoBlkTx.getTransaction() == null) {
            return false;
        }

        try {
            PaymentCode.getOpReturnData(utxoBlkTx.getTransaction());
            return true;
        } catch(IllegalArgumentException e) {
            //ignore, not a notification tx
        }

        return false;
    }

    /**
     * Determines the maximum total amount this wallet can send for the number and type of addresses at the given fee rate
     *
     * @param paymentAddresses the addresses to sent to (amounts are irrelevant)
     * @param feeRate          the fee rate in sats/vB
     * @return the maximum spendable amount (can be negative if the fee is higher than the combined UTXO value)
     */
    public long getMaxSpendable(List<Address> paymentAddresses, double feeRate, Map<BlockTransactionHashIndex, WalletNode> availableTxos) {
        long maxInputValue = 0;

        Map<Wallet, Integer> cachedInputWeightUnits = new HashMap<>();
        Transaction transaction = new Transaction();
        for(Map.Entry<BlockTransactionHashIndex, WalletNode> utxo : availableTxos.entrySet()) {
            int inputWeightUnits = cachedInputWeightUnits.computeIfAbsent(utxo.getValue().getWallet(), Wallet::getInputWeightUnits);
            long minInputValue = (long)Math.ceil(feeRate * inputWeightUnits / WITNESS_SCALE_FACTOR);
            Transaction prevTx = getWalletTransactionBody(utxo.getKey().getHash());
            if(utxo.getKey().getValue() > minInputValue && prevTx != null && prevTx.getOutputs().size() > utxo.getKey().getIndex()) {
                TransactionOutput prevTxOut = prevTx.getOutputs().get((int)utxo.getKey().getIndex());
                addDummySpendingInput(transaction, utxo.getValue(), prevTxOut);
                maxInputValue += utxo.getKey().getValue();
            }
        }

        for(Address address : paymentAddresses) {
            transaction.addOutput(1L, address);
        }

        long fee = (long)Math.floor(transaction.getVirtualSize() * feeRate);
        return maxInputValue - fee;
    }

    public boolean canSign(Transaction transaction) {
        return isValid() && !getSigningNodes(transaction).isEmpty();
    }

    /**
     * Determines which nodes in this wallet can sign which inputs in the provided transaction
     *
     * @param transaction The transaction to be signed, or that has been signed
     * @return A map if the PSBT inputs and the nodes that can sign them
     */
    public Map<TransactionInput, WalletNode> getSigningNodes(Transaction transaction) {
        return getSigningNodes(transaction, this::getWalletTransactionBody);
    }

    public Map<TransactionInput, WalletNode> getSigningNodes(Transaction transaction, Function<Sha256Hash, Transaction> inputTransactions) {
        return getSigningNodes(transaction, inputTransactions, getWalletOutputScripts());
    }

    /**
     * Determines the nodes in this wallet that can sign a transaction, against output scripts built once for several transactions, since building
     * them visits every address node of the wallet
     *
     * @param transaction The transaction to be signed, or that has been signed
     * @param inputTransactions Returns the transaction with the given txid, or null where it is not known
     * @param walletOutputScripts This wallet's output scripts, as returned by getWalletOutputScripts()
     * @return A map of the transaction inputs and the nodes that can sign them
     */
    public Map<TransactionInput, WalletNode> getSigningNodes(Transaction transaction, Function<Sha256Hash, Transaction> inputTransactions,
                                                             Map<Script, WalletNode> walletOutputScripts) {
        Map<TransactionInput, WalletNode> signingNodes = new LinkedHashMap<>();

        for(TransactionInput txInput : transaction.getInputs()) {
            Transaction inputTransaction = inputTransactions.apply(txInput.getOutpoint().getHash());
            if(inputTransaction != null && inputTransaction.getOutputs().size() > txInput.getOutpoint().getIndex()) {
                TransactionOutput utxo = inputTransaction.getOutputs().get((int)txInput.getOutpoint().getIndex());

                if(utxo != null) {
                    Script scriptPubKey = utxo.getScript();
                    WalletNode signingNode = walletOutputScripts.get(scriptPubKey);
                    if(signingNode != null) {
                        signingNodes.put(txInput, signingNode);
                    }
                }
            }
        }

        return signingNodes;
    }

    /**
     * Determines which keystores have signed a transaction
     *
     * @param transaction The signed transaction
     * @return A map keyed with the transactionInput mapped to a map of the signatures and associated keystores that signed it
     */
    public Map<TransactionInput, Map<TransactionSignature, Keystore>> getSignedKeystores(Transaction transaction) {
        return getSignedKeystores(transaction, this::getWalletTransactionBody);
    }

    /**
     * Determines which keystores have signed a transaction, looking up the transactions its inputs spend with the given function
     *
     * @param transaction The signed transaction
     * @param inputTransactions Returns the transaction with the given txid, or null where it is not known
     * @return A map keyed with the transactionInput mapped to a map of the signatures and associated keystores that signed it. A taproot input is absent
     * where any transaction spent by the inputs is unknown, since its signature hash commits to all of their outputs
     */
    public Map<TransactionInput, Map<TransactionSignature, Keystore>> getSignedKeystores(Transaction transaction, Function<Sha256Hash, Transaction> inputTransactions) {
        return getSignedKeystores(transaction, inputTransactions, getSigningNodes(transaction, inputTransactions));
    }

    private Map<TransactionInput, Map<TransactionSignature, Keystore>> getSignedKeystores(Transaction transaction, Function<Sha256Hash, Transaction> inputTransactions,
                                                                                         Map<TransactionInput, WalletNode> signingNodes) {
        Map<TransactionInput, Map<TransactionSignature, Keystore>> signedKeystores = new LinkedHashMap<>();

        boolean anyTaproot = signingNodes.values().stream().anyMatch(node -> node.getWallet().getScriptType() == P2TR);
        List<TransactionOutput> spentOutputs = anyTaproot ? getSpentOutputs(transaction, inputTransactions) : null;

        for(TransactionInput txInput : signingNodes.keySet()) {
            WalletNode walletNode = signingNodes.get(txInput);
            Wallet signingWallet = walletNode.getWallet();
            Map<ECKey, Keystore> keystoreKeysForNode = signingWallet.getKeystores().stream()
                    .collect(Collectors.toMap(keystore -> signingWallet.getScriptType().getOutputKey(signingWallet.getPolicyType(), keystore.getPubKey(walletNode)), Function.identity(),
                            (u, v) -> {
                                throw new IllegalStateException("Duplicate keys from different keystores for node " + walletNode);
                            },
                            LinkedHashMap::new));

            Map<ECKey, TransactionSignature> keySignatureMap = new LinkedHashMap<>();

            Transaction inputTransaction = inputTransactions.apply(txInput.getOutpoint().getHash());
            boolean taproot = signingWallet.getScriptType() == P2TR;
            if(inputTransaction != null && inputTransaction.getOutputs().size() > txInput.getOutpoint().getIndex() && (!taproot || spentOutputs != null)) {
                TransactionOutput spentTxo = inputTransaction.getOutputs().get((int)txInput.getOutpoint().getIndex());

                Script signingScript = getSigningScript(txInput, spentTxo);
                //Every input has a witness where any input of the transaction has one, empty for a non-witness input, so the script type spent decides where the signatures are
                boolean segwit = Arrays.asList(WITNESS_TYPES).contains(signingWallet.getScriptType());
                List<TransactionSignature> witnessSignatures = txInput.hasWitness() ? txInput.getWitness().getSignatures() : Collections.emptyList();
                List<TransactionSignature> signatures = segwit ? witnessSignatures : txInput.getScriptSig().getSignatures();
                Map<Byte, Sha256Hash> sigHashes = new HashMap<>();

                for(ECKey sigPublicKey : keystoreKeysForNode.keySet()) {
                    for(TransactionSignature signature : signatures) {
                        Sha256Hash hash = sigHashes.computeIfAbsent(signature.sighashFlags, sigHashType -> {
                            if(signingWallet.getScriptType() == P2TR) {
                                return transaction.hashForTaprootSignature(spentOutputs, txInput.getIndex(), !P2TR.isScriptType(signingScript), signingScript, sigHashType, null);
                            } else if(segwit) {
                                return transaction.hashForWitnessSignature(txInput.getIndex(), signingScript.getProgram(), spentTxo.getValue(), sigHashType);
                            } else {
                                return transaction.hashForLegacySignature(txInput.getIndex(), signingScript.getProgram(), sigHashType);
                            }
                        });

                        if(sigPublicKey.verify(hash, signature)) {
                            keySignatureMap.put(sigPublicKey, signature);
                        }
                    }
                }

                keystoreKeysForNode.keySet().retainAll(keySignatureMap.keySet());

                Map<TransactionSignature, Keystore> inputSignatureKeystores = new LinkedHashMap<>();
                for(ECKey signingKey : keystoreKeysForNode.keySet()) {
                    inputSignatureKeystores.put(keySignatureMap.get(signingKey), keystoreKeysForNode.get(signingKey));
                }

                signedKeystores.put(txInput, inputSignatureKeystores);
            }
        }

        return signedKeystores;
    }

    /**
     * Determines which inputs of a signed transaction spend this wallet's outputs without valid signatures from enough of its keystores to do so,
     * including those that cannot be checked because a transaction their signature hash commits to is unknown
     *
     * @param transaction The signed transaction
     * @param inputTransactions Returns the transaction with the given txid, or null where it is not known
     * @return The inputs spending this wallet's outputs that are not shown to be signed by it
     */
    public Set<TransactionInput> getUnsignedInputs(Transaction transaction, Function<Sha256Hash, Transaction> inputTransactions) {
        return getUnsignedInputs(transaction, inputTransactions, getWalletOutputScripts());
    }

    /**
     * Determines which inputs of a signed transaction spend this wallet's outputs without valid signatures from enough of its keystores to do so,
     * against output scripts built once for several transactions
     *
     * @param transaction The signed transaction
     * @param inputTransactions Returns the transaction with the given txid, or null where it is not known
     * @param walletOutputScripts This wallet's output scripts, as returned by getWalletOutputScripts()
     * @return The inputs spending this wallet's outputs that are not shown to be signed by it
     */
    public Set<TransactionInput> getUnsignedInputs(Transaction transaction, Function<Sha256Hash, Transaction> inputTransactions, Map<Script, WalletNode> walletOutputScripts) {
        Map<TransactionInput, WalletNode> signingNodes = getSigningNodes(transaction, inputTransactions, walletOutputScripts);
        Map<TransactionInput, Map<TransactionSignature, Keystore>> signedKeystores = getSignedKeystores(transaction, inputTransactions, signingNodes);
        Set<TransactionInput> unsignedInputs = new LinkedHashSet<>();
        for(Map.Entry<TransactionInput, WalletNode> entry : signingNodes.entrySet()) {
            Map<TransactionSignature, Keystore> signatures = signedKeystores.get(entry.getKey());
            int threshold = entry.getValue().getWallet().getDefaultPolicy().getNumSignaturesRequired();
            if(signatures == null || new HashSet<>(signatures.values()).size() < threshold) {
                unsignedInputs.add(entry.getKey());
            }
        }

        return unsignedInputs;
    }

    private List<TransactionOutput> getSpentOutputs(Transaction transaction, Function<Sha256Hash, Transaction> inputTransactions) {
        List<TransactionOutput> spentOutputs = new ArrayList<>(transaction.getInputs().size());
        for(TransactionInput input : transaction.getInputs()) {
            Transaction inputTransaction = inputTransactions.apply(input.getOutpoint().getHash());
            if(inputTransaction == null || inputTransaction.getOutputs().size() <= input.getOutpoint().getIndex()) {
                return null;
            }
            spentOutputs.add(inputTransaction.getOutputs().get((int)input.getOutpoint().getIndex()));
        }

        return spentOutputs;
    }

    private Transaction getWalletTransactionBody(Sha256Hash txid) {
        BlockTransaction blockTransaction = getWalletTransaction(txid);
        return blockTransaction == null ? null : blockTransaction.getTransaction();
    }

    private Script getSigningScript(TransactionInput txInput, TransactionOutput spentTxo) {
        Script signingScript = spentTxo.getScript();

        if(P2SH.isScriptType(signingScript)) {
            signingScript = txInput.getScriptSig().getFirstNestedScript();
        }

        if(P2WPKH.isScriptType(signingScript)) {
            signingScript = ScriptType.P2PKH.getOutputScript(signingScript.getPubKeyHash());
        } else if(P2WSH.isScriptType(signingScript) && txInput.hasWitness()) {
            signingScript = txInput.getWitness().getWitnessScript();
        }

        return signingScript;
    }

    public boolean canSign(PSBT psbt) {
        return isValid() && !getSigningNodes(psbt).isEmpty();
    }

    public boolean canSignAllInputs(PSBT psbt) {
        return isValid() && getSigningNodes(psbt, false).size() == psbt.getPsbtInputs().size();
    }

    /**
     * Determines which nodes in this wallet can sign which inputs in the provided PSBT
     *
     * @param psbt The PSBT to be signed
     * @return A map if the PSBT inputs and the nodes that can sign them
     */
    public Map<PSBTInput, WalletNode> getSigningNodes(PSBT psbt) {
        return getSigningNodes(psbt, true);
    }

    public Map<PSBTInput, WalletNode> getSigningNodes(PSBT psbt, boolean useDerivationFallback) {
        Map<PSBTInput, WalletNode> signingNodes = new LinkedHashMap<>();
        Map<Script, WalletNode> walletOutputScripts = getWalletOutputScripts();

        for(PSBTInput psbtInput : psbt.getPsbtInputs()) {
            TransactionOutput utxo = psbtInput.getUtxo();

            if(utxo != null) {
                Script scriptPubKey = utxo.getScript();
                WalletNode signingNode = walletOutputScripts.get(scriptPubKey);

                // BIP32-derivation fallback for inputs beyond the wallet's derived address range
                if(signingNode == null && useDerivationFallback && policyType != PolicyType.SINGLE_SP) {
                    signingNode = getSigningNodeFromDerivation(psbtInput, scriptPubKey);
                }

                if(signingNode != null) {
                    signingNodes.put(psbtInput, signingNode);
                }
            }
        }

        return signingNodes;
    }

    private WalletNode getSigningNodeFromDerivation(PSBTInput psbtInput, Script scriptPubKey) {
        Map<ECKey, KeyDerivation> derivedPublicKeys = psbtInput.getDerivedPublicKeys();
        Map<ECKey, Map<KeyDerivation, List<Sha256Hash>>> tapDerivedPublicKeys = psbtInput.getTapDerivedPublicKeys();

        for(Map.Entry<ECKey, KeyDerivation> entry : derivedPublicKeys.entrySet()) {
            WalletNode node = matchDerivation(entry.getValue(), scriptPubKey);
            if(node != null) {
                return node;
            }
        }

        for(Map.Entry<ECKey, Map<KeyDerivation, List<Sha256Hash>>> entry : tapDerivedPublicKeys.entrySet()) {
            for(KeyDerivation keyDerivation : entry.getValue().keySet()) {
                WalletNode node = matchDerivation(keyDerivation, scriptPubKey);
                if(node != null) {
                    return node;
                }
            }
        }

        return null;
    }

    private WalletNode matchDerivation(KeyDerivation keyDerivation, Script scriptPubKey) {
        for(Keystore keystore : getKeystores()) {
            ECKey derivedKey = keystore.getPubKeyForDerivation(keyDerivation);
            if(derivedKey == null) {
                continue;
            }

            List<ChildNumber> fullPath = keyDerivation.getDerivation();
            List<ChildNumber> keystorePath = keystore.getKeyDerivation().getDerivation();
            List<ChildNumber> remaining;
            if(fullPath.size() > keystorePath.size() && fullPath.subList(0, keystorePath.size()).equals(keystorePath)) {
                remaining = fullPath.subList(keystorePath.size(), fullPath.size());
            } else {
                remaining = fullPath;
            }
            if(remaining.size() != 2) {
                continue;
            }

            KeyPurpose keyPurpose = KeyPurpose.fromChildNumber(remaining.get(0));
            int addressIndex = remaining.get(1).num();

            if(keyPurpose == null || !getWalletKeyPurposes().contains(keyPurpose)) {
                continue;
            }

            WalletNode purposeNode = getNode(keyPurpose);
            WalletNode targetNode = null;
            for(WalletNode child : purposeNode.getChildren()) {
                if(child.getIndex() == addressIndex) {
                    targetNode = child;
                    break;
                }
            }
            if(targetNode == null) {
                targetNode = new WalletNode(this, keyPurpose, addressIndex);
            }

            Script expectedScript = getOutputScript(targetNode);
            if(expectedScript.equals(scriptPubKey)) {
                return targetNode;
            }
        }

        return null;
    }

    public Collection<Keystore> getSigningKeystores(PSBT psbt) {
        Set<Keystore> signingKeystores = new LinkedHashSet<>();

        for(Map.Entry<ExtendedKey, KeyDerivation> entry : psbt.getExtendedPublicKeys().entrySet()) {
            for(Keystore keystore : getKeystores()) {
                if(entry.getKey().equals(keystore.getExtendedPublicKey()) && entry.getValue().equals(keystore.getKeyDerivation())) {
                    signingKeystores.add(keystore);
                }
            }
        }

        for(PSBTInput psbtInput : psbt.getPsbtInputs()) {
            for(Map.Entry<ECKey, KeyDerivation> entry : psbtInput.getDerivedPublicKeys().entrySet()) {
                for(Keystore keystore : getKeystores().stream().filter(k -> !signingKeystores.contains(k)).toList()) {
                    ECKey derivedKey = keystore.getPubKeyForDerivation(entry.getValue());
                    if(derivedKey != null && Arrays.equals(entry.getKey().getPubKey(), derivedKey.getPubKey())) {
                        signingKeystores.add(keystore);
                    }
                }
            }
        }

        return signingKeystores;
    }

    public Integer getRequiredGapLimit(PSBT psbt) {
        if(policyType == PolicyType.SINGLE_SP) {
            return null;
        }

        Wallet copy = this.copy();
        for(KeyPurpose keyPurpose : KeyPurpose.DEFAULT_PURPOSES) {
            WalletNode purposeNode = copy.getNode(keyPurpose);
            purposeNode.fillToIndex(purposeNode.getChildren().size() + SEARCH_LOOKAHEAD);
        }
        Map<PSBTInput, WalletNode> copySigningNodes = copy.getSigningNodes(psbt, false);
        boolean found = false;
        int gapLimit = getGapLimit();
        for(KeyPurpose keyPurpose : KeyPurpose.DEFAULT_PURPOSES) {
            OptionalInt optHighestIndex = copySigningNodes.values().stream().filter(node -> node.getKeyPurpose() == keyPurpose).mapToInt(WalletNode::getIndex).max();
            if(optHighestIndex.isPresent()) {
                found = true;
                Integer highestUsedIndex = getNode(keyPurpose).getHighestUsedIndex();
                gapLimit = Math.max(gapLimit, optHighestIndex.getAsInt() - (highestUsedIndex == null ? -1 : highestUsedIndex));
            }
        }

        return found ? gapLimit : null;
    }

    /**
     * Determines which keystores have signed a PSBT
     *
     * @param psbt The partially signed or finalized PSBT
     * @return A map keyed with the PSBTInput mapped to a map of the signatures and associated keystores that signed it
     */
    public Map<PSBTInput, Map<TransactionSignature, Keystore>> getSignedKeystores(PSBT psbt) {
        Map<PSBTInput, WalletNode> signingNodes = getSigningNodes(psbt);
        Map<PSBTInput, Map<TransactionSignature, Keystore>> signedKeystores = new LinkedHashMap<>();

        for(PSBTInput psbtInput : signingNodes.keySet()) {
            WalletNode walletNode = signingNodes.get(psbtInput);
            Wallet signingWallet = walletNode.getWallet();
            Map<ECKey, Keystore> keystoreKeysForNode = signingWallet.getKeystores().stream()
                    .collect(Collectors.toMap(keystore -> signingWallet.getScriptType().getOutputKey(signingWallet.getPolicyType(), keystore.getPubKey(walletNode)), Function.identity(),
                            (u, v) -> {
                                throw new IllegalStateException("Duplicate keys from different keystores for node " + walletNode);
                            },
                            LinkedHashMap::new));

            Map<ECKey, TransactionSignature> keySignatureMap;
            if(psbt.isFinalized() || psbtInput.isTaproot()) {
                keySignatureMap = psbtInput.getSigningKeys(keystoreKeysForNode.keySet());
            } else {
                keySignatureMap = psbtInput.getPartialSignatures();
            }

            keystoreKeysForNode.keySet().retainAll(keySignatureMap.keySet());

            Map<TransactionSignature, Keystore> inputSignatureKeystores = new LinkedHashMap<>();
            for(ECKey signingKey : keystoreKeysForNode.keySet()) {
                inputSignatureKeystores.put(keySignatureMap.get(signingKey), keystoreKeysForNode.get(signingKey));
            }

            signedKeystores.put(psbtInput, inputSignatureKeystores);
        }

        return signedKeystores;
    }

    public void sign(PSBT psbt) throws MnemonicException {
        sign(getSigningNodes(psbt));
    }

    public void sign(Map<PSBTInput, WalletNode> signingNodes) throws MnemonicException {
        //Every input is checked before any is signed, so a refused PSBT is not left partly signed
        signingNodes.keySet().forEach(PSBTInput::verifySilentPaymentSigHash);

        for(Map.Entry<PSBTInput, WalletNode> signingEntry : signingNodes.entrySet()) {
            Wallet signingWallet = signingEntry.getValue().getWallet();
            for(Keystore keystore : signingWallet.getKeystores()) {
                if(keystore.hasPrivateKey()) {
                    PSBTInput psbtInput = signingEntry.getKey();

                    if(!psbtInput.isSigned()) {
                        if(psbtInput.getSilentPaymentsTweak() != null && keystore.getSilentPaymentScanAddress() != null && signingWallet.getPolicyType() == PolicyType.SINGLE_SP) {
                            ECKey spendPrivKey = keystore.getSpendPrivateKey(psbtInput.getSilentPaymentsSpendDerivations());
                            psbtInput.signSilentPayments(spendPrivKey);
                        } else {
                            ECKey privKey = signingWallet.getScriptType().getOutputKey(signingWallet.getPolicyType(), keystore.getKey(signingEntry.getValue()));
                            psbtInput.sign(privKey);
                        }
                    }
                }
            }
        }
    }

    /**
     * Returns the subset of PSBT_OUT_SP_V0_INFO entries whose claimed silent payment address
     * actually derives the PSBT output script under BIP-352, as proven by the PSBT's BIP-375
     * ECDH shares and DLEQ proofs (global or per-input form) against this wallet's input public
     * keys. Verification uses public keys only and works for both software and hardware keystores.
     * Returns an empty map if any input is not from this wallet, if BIP-375 metadata is missing
     * or inconsistent, if any DLEQ proof fails to verify, or if any claimed script does not
     * match the BIP-352 derivation.
     */
    public Map<Address, SilentPaymentAddress> verifySilentPaymentOutputs(PSBT psbt) {
        Map<Address, SilentPaymentAddress> verified = new LinkedHashMap<>();
        if(psbt == null) {
            return verified;
        }

        List<PSBTOutput> spOutputs = new ArrayList<>();
        for(PSBTOutput psbtOutput : psbt.getPsbtOutputs()) {
            if(psbtOutput.getSilentPaymentAddress() == null) {
                continue;
            }
            Script script = psbtOutput.getScript();
            if(script == null || script.getToAddress() == null) {
                return verified;
            }
            spOutputs.add(psbtOutput);
        }

        if(spOutputs.isEmpty()) {
            return verified;
        }

        try {
            verifySilentPaymentScripts(psbt, getSigningNodes(psbt));

            for(PSBTOutput psbtOutput : spOutputs) {
                verified.put(psbtOutput.getScript().getToAddress(), psbtOutput.getSilentPaymentAddress());
            }
        } catch(Exception e) {
            return new LinkedHashMap<>();
        }

        return verified;
    }

    /**
     * Verifies the silent payment output scripts already resolved in the given PSBT against the nodes of this wallet providing its inputs.
     *
     * @param psbt the PSBT to verify
     * @throws InvalidSilentPaymentException if a resolved silent payment output script cannot be verified
     */
    public void verifySilentPaymentScripts(PSBT psbt) throws InvalidSilentPaymentException {
        if(psbt == null || !psbt.hasSilentPaymentOutputs()) {
            return;
        }

        verifySilentPaymentScripts(psbt, getSigningNodes(psbt));
    }

    /**
     * Verifies that the silent payment output scripts already resolved in the given PSBT are derived from the claimed silent payment addresses,
     * as proven by the PSBT's BIP-375 ECDH shares and DLEQ proofs against the public keys of this wallet's inputs.
     * Verification is skipped only while every silent payment output is still unresolved and nothing has yet signed over them, since the BIP-352 index
     * of the outputs sharing a scan key is taken from the resolved scripts alone - a partially resolved set is rejected rather than verified.
     * Since a resolved script is not part of the transaction the PSBT represents, an unproven script must be rejected before a signature commits to it.
     *
     * @param psbt the PSBT to verify
     * @param signingNodes the wallet nodes providing the PSBT inputs
     * @throws InvalidSilentPaymentException if a resolved silent payment output script cannot be verified
     */
    public void verifySilentPaymentScripts(PSBT psbt, Map<PSBTInput, WalletNode> signingNodes) throws InvalidSilentPaymentException {
        List<PSBTOutput> silentOutputs = psbt.getPsbtOutputs().stream().filter(psbtOutput -> psbtOutput.getSilentPaymentAddress() != null).collect(Collectors.toList());
        //An unresolved silent payment output has an omitted or empty script, and any other script must be proven whether or not it parses as an address
        long resolved = silentOutputs.stream().filter(psbtOutput -> psbtOutput.getScript() != null && !psbtOutput.getScript().isEmpty()).count();
        if(resolved == 0) {
            //An unresolved set is what a wallet hands a signer to compute, so it is only a problem once something has signed over it: a signature
            //commits to the output scripts, and one made while they are still empty can never be valid. Refusing it here keeps such a PSBT from being
            //combined, saved or exported, where the check made when the transaction is extracted would refuse only the broadcast
            if(!silentOutputs.isEmpty() && psbt.getPsbtInputs().stream().anyMatch(psbtInput -> !psbtInput.getPartialSignatures().isEmpty()
                    || psbtInput.getTapKeyPathSignature() != null || psbtInput.isFinalized())) {
                throw new InvalidSilentPaymentException("Signatures cannot commit to silent payment outputs that have not been computed");
            }

            return;
        }

        if(resolved != silentOutputs.size()) {
            throw new InvalidSilentPaymentException("Silent payment outputs must be all resolved or all unresolved to verify the BIP-352 output index");
        }

        if(psbt.getPsbtInputs().size() != signingNodes.size()) {
            throw new InvalidSilentPaymentException("The silent payment outputs cannot be verified because not all of the inputs are from this wallet");
        }

        Map<TransactionInput, ECKey> inputPublicKeys = new LinkedHashMap<>();
        Transaction transaction = psbt.getTransaction();
        for(int i = 0; i < psbt.getPsbtInputs().size(); i++) {
            PSBTInput psbtInput = psbt.getPsbtInputs().get(i);
            ECKey publicKey = SilentPaymentUtils.getInputPublicKey(signingNodes.get(psbtInput));
            if(publicKey == null) {
                throw new InvalidSilentPaymentException("The silent payment outputs cannot be verified because an input public key could not be derived");
            }
            inputPublicKeys.put(transaction.getInputs().get(i), publicKey);
        }

        try {
            psbt.validateSilentPayments(inputPublicKeys);
        } catch(PSBTProofException e) {
            throw new InvalidSilentPaymentException("Silent payment metadata in PSBT failed BIP-375 verification: " + e.getMessage());
        }
    }

    public List<SilentPayment> computeSilentPaymentOutputs(PSBT psbt, Map<PSBTInput, WalletNode> signingNodes) throws InvalidSilentPaymentException {
        List<PSBTOutput> silentOutputs = psbt.getPsbtOutputs().stream().filter(psbtOutput -> psbtOutput.getSilentPaymentAddress() != null).collect(Collectors.toList());
        if(silentOutputs.isEmpty()) {
            return Collections.emptyList();
        }

        if(psbt.getPsbtInputs().size() != signingNodes.size()) {
            throw new InvalidSilentPaymentException("All inputs must be from wallet to calculate silent payment addresses");
        }

        List<PSBTOutput> preComputedOutputs = new ArrayList<>();
        List<PSBTOutput> computeOutputs = new ArrayList<>();
        for(PSBTOutput silentOutput : silentOutputs) {
            Script script = silentOutput.getScript();
            //Only an unresolved output has an empty script, so any other script must be proven rather than replaced by the computed one
            if(script != null && !script.isEmpty()) {
                preComputedOutputs.add(silentOutput);
            } else {
                computeOutputs.add(silentOutput);
            }
        }

        List<SilentPayment> results = new ArrayList<>();

        if(!preComputedOutputs.isEmpty()) {
            verifySilentPaymentScripts(psbt, signingNodes);
            for(PSBTOutput silentOutput : preComputedOutputs) {
                results.add(new SilentPayment(silentOutput.getSilentPaymentAddress(), silentOutput.getScript().getToAddress(), null, silentOutput.getAmount(), false));
            }
        }

        if(!computeOutputs.isEmpty()) {
            List<SilentPayment> silentPayments = computeOutputs.stream()
                    .map(psbtOutput -> new SilentPayment(psbtOutput.getSilentPaymentAddress(), null, psbtOutput.getAmount(), false)).collect(Collectors.toList());
            Map<HashIndex, WalletNode> utxos = signingNodes.keySet().stream()
                    .collect(Collectors.toMap(psbtInput -> new HashIndex(psbtInput.getPrevTxid(), psbtInput.getPrevIndex()), signingNodes::get));
            Map<ECKey, SilentPaymentUtils.EcdhShareAndProof> scanKeyProofs = SilentPaymentUtils.computeOutputAddresses(silentPayments, utxos);
            scanKeyProofs.forEach((key, ecdhShareAndProof) -> {
                psbt.getSilentPaymentsEcdhShares().put(key, ecdhShareAndProof.ecdhShare());
                psbt.getSilentPaymentsDLEQProofs().put(key, ecdhShareAndProof.dleqProof());
            });

            for(int i = 0; i < computeOutputs.size(); i++) {
                PSBTOutput silentOutput = computeOutputs.get(i);
                SilentPayment silentPayment = silentPayments.get(i);
                if(!silentPayment.isAddressComputed()) {
                    throw new InvalidSilentPaymentException("Silent payment address was not calculated");
                }

                Script outputScript = silentPayment.getAddress().getOutputScript();
                silentOutput.setScript(outputScript);
            }

            results.addAll(silentPayments);
        }

        return results;
    }

    public void finalise(PSBT psbt) {
        int threshold = getDefaultPolicy().getNumSignaturesRequired();
        Map<PSBTInput, WalletNode> signingNodes = getSigningNodes(psbt);

        for(int i = 0; i < psbt.getTransaction().getInputs().size(); i++) {
            TransactionInput txInput = psbt.getTransaction().getInputs().get(i);
            PSBTInput psbtInput = psbt.getPsbtInputs().get(i);

            if(psbtInput.isFinalized()) {
                continue;
            }

            WalletNode signingNode = signingNodes.get(psbtInput);

            //Transaction parent on PSBT utxo might be null in a witness tx, so get utxo tx hash and utxo index from PSBT tx input
            TransactionOutput utxo = new TransactionOutput(null, psbtInput.getUtxo().getValue(), psbtInput.getUtxo().getScript()) {
                @Override
                public Sha256Hash getHash() {
                    return txInput.getOutpoint().getHash();
                }

                @Override
                public int getIndex() {
                    return (int)txInput.getOutpoint().getIndex();
                }
            };

            //TODO: Handle taproot scriptpath spending
            int signaturesAvailable = psbtInput.isTaproot() ? (psbtInput.getTapKeyPathSignature() != null ? 1 : 0) : psbtInput.getPartialSignatures().size();
            if(signaturesAvailable >= threshold && signingNode != null) {
                Transaction transaction = new Transaction();

                TransactionInput finalizedTxInput;
                Wallet signingWallet = signingNode.getWallet();
                if(signingWallet.getPolicyType().equals(PolicyType.SINGLE_HD) || signingWallet.getPolicyType().equals(PolicyType.SINGLE_SP)) {
                    ECKey pubKey = signingNode.getPubKey();
                    TransactionSignature transactionSignature = psbtInput.isTaproot() ? psbtInput.getTapKeyPathSignature() : psbtInput.getPartialSignature(pubKey);
                    if(transactionSignature == null) {
                        throw new IllegalArgumentException("Pubkey of partial signature does not match wallet pubkey");
                    }

                    finalizedTxInput = signingWallet.getScriptType().addSpendingInput(signingWallet.getPolicyType(), transaction, utxo, pubKey, transactionSignature);
                } else if(signingWallet.getPolicyType().equals(PolicyType.MULTI_HD)) {
                    List<ECKey> pubKeys = signingNode.getPubKeys();

                    Map<ECKey, TransactionSignature> pubKeySignatures = new TreeMap<>(new ECKey.LexicographicECKeyComparator());
                    for(ECKey pubKey : pubKeys) {
                        pubKeySignatures.put(pubKey, psbtInput.getPartialSignature(pubKey));
                    }

                    List<TransactionSignature> signatures = pubKeySignatures.values().stream().filter(Objects::nonNull).collect(Collectors.toList());
                    if(signatures.size() < threshold) {
                        throw new IllegalArgumentException("Pubkeys of partial signatures do not match wallet pubkeys");
                    }

                    finalizedTxInput = signingWallet.getScriptType().addMultisigSpendingInput(signingWallet.getPolicyType(), transaction, utxo, threshold, pubKeySignatures);
                } else {
                    throw new UnsupportedOperationException("Cannot finalise PSBT for policy type " + signingWallet.getPolicyType());
                }

                psbtInput.setFinalScriptSig(finalizedTxInput.getScriptSig());
                psbtInput.setFinalScriptWitness(finalizedTxInput.getWitness());
                psbtInput.clearNonFinalFields();
            } else if(signingNode == null) {
                finaliseExternalInput(psbtInput, utxo, signaturesAvailable);
            }
        }

        psbt.getPsbtOutputs().forEach(PSBTOutput::clearNonFinalFields);
    }

    private void finaliseExternalInput(PSBTInput psbtInput, TransactionOutput utxo, int signaturesAvailable) {
        Script signingScript = psbtInput.getSigningScript();
        ScriptType inputScriptType = psbtInput.getScriptType();
        if(signingScript == null || inputScriptType == null) {
            return;
        }

        int inputThreshold;
        try {
            inputThreshold = signingScript.getNumRequiredSignatures();
        } catch(NonStandardScriptException e) {
            return;
        }

        if(signaturesAvailable < inputThreshold) {
            return;
        }

        Transaction transaction = new Transaction();
        TransactionInput finalizedTxInput;

        if(MULTISIG.isScriptType(signingScript)) {
            ECKey[] scriptPubKeys = MULTISIG.getPublicKeysFromScript(signingScript);
            Map<ECKey, TransactionSignature> pubKeySignatures = new TreeMap<>(new ECKey.LexicographicECKeyComparator());
            for(ECKey pubKey : scriptPubKeys) {
                pubKeySignatures.put(pubKey, psbtInput.getPartialSignature(pubKey));
            }

            long matched = pubKeySignatures.values().stream().filter(Objects::nonNull).count();
            if(matched < inputThreshold) {
                return;
            }

            finalizedTxInput = inputScriptType.addMultisigSpendingInput(PolicyType.MULTI_HD, transaction, utxo, inputThreshold, pubKeySignatures);
        } else if(inputThreshold == 1) {
            ECKey pubKey;
            TransactionSignature signature;
            PolicyType policyType;
            if(psbtInput.isTaproot()) {
                //The witness program is the tweaked output key - pass it as SINGLE_SP so getOutputKey does not tweak again
                policyType = PolicyType.SINGLE_SP;
                pubKey = P2TR.getPublicKeyFromScript(utxo.getScript());
                signature = psbtInput.getTapKeyPathSignature();
            } else if(psbtInput.getPartialSignatures().size() == 1) {
                policyType = PolicyType.SINGLE_HD;
                Map.Entry<ECKey, TransactionSignature> entry = psbtInput.getPartialSignatures().entrySet().iterator().next();
                pubKey = entry.getKey();
                signature = entry.getValue();
            } else {
                return;
            }

            if(signature == null) {
                return;
            }

            finalizedTxInput = inputScriptType.addSpendingInput(policyType, transaction, utxo, pubKey, signature);
        } else {
            return;
        }

        psbtInput.setFinalScriptSig(finalizedTxInput.getScriptSig());
        psbtInput.setFinalScriptWitness(finalizedTxInput.getWitness());
        psbtInput.clearNonFinalFields();
    }

    public BitcoinUnit getAutoUnit() {
        for(KeyPurpose keyPurpose : KeyPurpose.values()) {
            for(WalletNode addressNode : getNode(keyPurpose).getChildren()) {
                for(BlockTransactionHashIndex output : addressNode.getTransactionOutputs()) {
                    if(output.getValue() >= BitcoinUnit.getAutoThreshold()) {
                        return BitcoinUnit.BTC;
                    }
                }
            }
        }

        return BitcoinUnit.SATOSHIS;
    }

    public void clearNodes(Wallet previousWallet) {
        detachedLabels.putAll(previousWallet.getDetachedLabels(true));
        //This wallet may be a copy taken before the previous wallet last recorded or cleared a silent payment address
        silentPaymentAddresses.clear();
        silentPaymentAddresses.putAll(previousWallet.silentPaymentAddresses);
        //The labels of outputs paid to others are not part of the history, and likewise may have changed since this copy was taken
        externalOutputLabels.clear();
        externalOutputLabels.putAll(previousWallet.externalOutputLabels);
        //The fiat rates recorded for transactions are likewise not part of the history, and are taken from the wallet's own field as only those of a master wallet are used
        fiatRates.clear();
        fiatRates.putAll(previousWallet.fiatRates);
        purposeNodes.clear();
        transactions.clear();
        storedBlockHeight = 0;
    }

    public void clearHistory() {
        detachedLabels.putAll(getDetachedLabels(false));
        for(WalletNode purposeNode : purposeNodes) {
            purposeNode.clearHistory();
        }

        transactions.clear();
        storedBlockHeight = 0;

        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.isNested()) {
                childWallet.clearHistory();
            }
        }
    }

    private Map<String, String> getDetachedLabels(boolean includeAddresses) {
        //A transaction without a label takes that of the first labelled address paying it to return to the history, so its label is theirs only where they all have it
        Map<Sha256Hash, Set<String>> addressLabels = new HashMap<>();
        for(WalletNode purposeNode : purposeNodes) {
            for(WalletNode addressNode : purposeNode.getChildren()) {
                if(addressNode.getLabel() != null && !addressNode.getLabel().isEmpty()) {
                    for(BlockTransactionHashIndex output : addressNode.getTransactionOutputs()) {
                        addressLabels.computeIfAbsent(output.getHash(), txid -> new HashSet<>()).add(addressNode.getLabel());
                    }
                }
            }
        }

        Map<String, String> labels = new HashMap<>();
        for(BlockTransaction blockTransaction : transactions.values()) {
            if(blockTransaction.getLabel() != null && !blockTransaction.getLabel().isEmpty()
                    && !addressLabels.getOrDefault(blockTransaction.getHash(), Collections.emptySet()).equals(Set.of(blockTransaction.getLabel()))) {
                labels.put(blockTransaction.getHashAsString(), blockTransaction.getLabel());
            }
        }

        for(WalletNode purposeNode : purposeNodes) {
            for(WalletNode addressNode : purposeNode.getChildren()) {
                if(includeAddresses && addressNode.getLabel() != null && !addressNode.getLabel().isEmpty()) {
                    labels.put(addressNode.getAddress().toString(), addressNode.getLabel());
                }

                for(BlockTransactionHashIndex output : addressNode.getTransactionOutputs()) {
                    if(output.getLabel() != null && !output.getLabel().isEmpty() && !addressNode.isLabelFromAddress(output.getLabel())) {
                        labels.put(output.getHash().toString() + "<" + output.getIndex(), output.getLabel());
                    }

                    if(output.getStatus() != null) {
                        labels.put(output.getHash().toString() + ":" + output.getIndex(), output.getStatus().toString());
                    }

                    if(output.isSpent() && output.getSpentBy().getLabel() != null && !output.getSpentBy().getLabel().isEmpty()) {
                        labels.put(output.getSpentBy().getHash() + ">" + output.getSpentBy().getIndex(), output.getSpentBy().getLabel());
                    }
                }
            }
        }

        return labels;
    }

    public boolean isValid() {
        try {
            checkWallet();
        } catch(InvalidWalletException e) {
            return false;
        }

        return true;
    }

    public void checkWallet() throws InvalidWalletException {
        if(policyType == null) {
            throw new InvalidWalletException("No policy type specified");
        }

        if(scriptType == null) {
            throw new InvalidWalletException("No script type specified");
        }

        if(defaultPolicy == null) {
            throw new InvalidWalletException("No default policy specified");
        }

        if(keystores.isEmpty()) {
            throw new InvalidWalletException("No keystores specified");
        }

        if(!ScriptType.getScriptTypesForPolicyType(policyType).contains(scriptType)) {
            throw new InvalidWalletException("Script type of " + scriptType + " is not valid for a policy type of " + policyType);
        }

        int numSigs;
        try {
            numSigs = defaultPolicy.getNumSignaturesRequired();
        } catch(Exception e) {
            throw new InvalidWalletException("Cannot determine number of required signatures to sign a transaction");
        }

        if((policyType.equals(PolicyType.SINGLE_HD) || policyType.equals(PolicyType.SINGLE_SP)) && (numSigs != 1 || keystores.size() != 1)) {
            throw new InvalidWalletException(policyType + " wallet needs " + numSigs + " and has " + keystores.size() + " keystores");
        }

        if(policyType.equals(PolicyType.MULTI_HD) && (numSigs < 1 || numSigs > keystores.size())) {
            throw new InvalidWalletException(policyType + " wallet needs " + numSigs + " and has " + keystores.size() + " keystores");
        }

        if(policyType.equals(PolicyType.MULTI_HD) && keystores.size() > scriptType.getMaxCosigners()) {
            throw new InvalidWalletException(scriptType.getName() + " wallets support a maximum of " + scriptType.getMaxCosigners() + " cosigners, but this wallet has " + keystores.size());
        }

        if(policyType.equals(PolicyType.SINGLE_HD) && keystores.getFirst().getExtendedPublicKey() == null) {
            throw new InvalidWalletException(policyType + " wallet needs an extended public key");
        }

        if(policyType.equals(PolicyType.SINGLE_SP) && keystores.getFirst().getSilentPaymentScanAddress() == null) {
            throw new InvalidWalletException(policyType + " wallet needs a silent payment scan address");
        }

        if(containsDuplicateKeystoreLabels()) {
            throw new InvalidWalletException("Wallet keystores have duplicate labels");
        }

        for(Keystore keystore : keystores) {
            try {
                keystore.checkKeystore();
            } catch(InvalidKeystoreException e) {
                throw new InvalidWalletException("Keystore " + keystore.getLabel() + " is invalid (" + e.getMessage() + ")", e);
            }

            if(derivationMatchesAnotherScriptType(keystore.getKeyDerivation().getDerivationPath())) {
                throw new InvalidWalletException("Keystore " + keystore.getLabel() + " derivation of " + keystore.getKeyDerivation().getDerivationPath() + " in " + scriptType.getName() + " wallet matches another default script type.");
            }

            if(derivationMatchesAnotherNetwork(keystore.getKeyDerivation().getDerivationPath())) {
                throw new InvalidWalletException("Keystore " + keystore.getLabel() + " derivation of " + keystore.getKeyDerivation().getDerivationPath() + " in " + scriptType.getName() + " wallet matches another network.");
            }
        }

        if(containsDuplicateExtendedKeys()) {
            throw new InvalidWalletException("Wallet keystores have duplicate extended public keys");
        }
    }

    public boolean derivationMatchesAnotherScriptType(String derivationPath) {
        return getOtherScriptTypeMatchingDerivation(derivationPath).isPresent();
    }

    public Optional<ScriptType> getOtherScriptTypeMatchingDerivation(String derivationPath) {
        if(Boolean.TRUE.toString().equals(System.getProperty(ALLOW_DERIVATIONS_MATCHING_OTHER_SCRIPT_TYPES_PROPERTY))) {
            return Optional.empty();
        }

        if(scriptType != null && scriptType.getAccount(derivationPath) > -1) {
            return Optional.empty();
        }

        return Arrays.stream(ScriptType.values()).filter(scriptType -> !scriptType.equals(this.scriptType) && scriptType.getAccount(derivationPath, true) > -1).findFirst();
    }

    public boolean derivationMatchesAnotherNetwork(String derivationPath) {
        if(Boolean.TRUE.toString().equals(System.getProperty(ALLOW_DERIVATIONS_MATCHING_OTHER_NETWORKS_PROPERTY))) {
            return false;
        }

        if(scriptType != null && scriptType.getAccount(derivationPath, true) > -1) {
            return ScriptType.derivationMatchesAnotherNetwork(derivationPath);
        }

        return false;
    }

    public boolean containsDuplicateKeystoreLabels() {
        if(keystores.size() <= 1) {
            return false;
        }

        return !keystores.stream().map(Keystore::getLabel).allMatch(new HashSet<>()::add);
    }

    public boolean containsDuplicateExtendedKeys() {
        if(keystores.size() <= 1) {
            return false;
        }

        for(int i = 0; i < keystores.size(); i++) {
            ExtendedKey extendedPublicKey = keystores.get(i).getExtendedPublicKey();
            if(extendedPublicKey != null && keystores.subList(i + 1, keystores.size()).stream().anyMatch(k -> extendedPublicKey.hasSameKey(k.getExtendedPublicKey()))) {
                return true;
            }
        }

        return false;
    }

    public List<Keystore> makeLabelsUnique(Keystore newKeystore) {
        List<Keystore> changedKeystores = new ArrayList<>();
        Set<String> labels = getKeystores().stream().map(Keystore::getBaseLabel).collect(Collectors.toSet());
        if(!labels.add(newKeystore.getBaseLabel())) {
            makeLabelsUnique(newKeystore, false, changedKeystores);
        }
        return changedKeystores;
    }

    private int makeLabelsUnique(Keystore newKeystore, boolean duplicateFound, List<Keystore> changedKeystores) {
        int max = 0;
        for(Keystore keystore : getKeystores()) {
            String newKeystoreLabel = newKeystore.getLabel().equals(Keystore.DEFAULT_LABEL) ? Keystore.DEFAULT_LABEL.substring(0, Keystore.DEFAULT_LABEL.length() - 2) : newKeystore.getLabel();
            if(newKeystore != keystore && keystore.getLabel().startsWith(newKeystoreLabel)) {
                duplicateFound = true;
                String remainder = keystore.getLabel().substring(newKeystoreLabel.length());
                if(remainder.isEmpty()) {
                    String existingLabel = keystore.getLabel();
                    max = makeLabelsUnique(keystore, true, changedKeystores);
                    if(!keystore.getLabel().equals(existingLabel)) {
                        changedKeystores.add(keystore);
                    }
                } else {
                    try {
                        int count = Integer.parseInt(remainder.trim());
                        max = Math.max(max, count);
                    } catch(NumberFormatException e) {
                        //ignore, no terminating number
                    }
                }
            }
        }

        if(duplicateFound) {
            max++;
            if(newKeystore.getLabel().equals(Keystore.DEFAULT_LABEL)) {
                newKeystore.setLabel(Keystore.DEFAULT_LABEL.substring(0, Keystore.DEFAULT_LABEL.length() - 2) + " " + max);
            } else if(newKeystore.getLabel().length() + Integer.toString(max).length() + 1 > Keystore.MAX_LABEL_LENGTH) {
                newKeystore.setLabel(newKeystore.getLabel().substring(0, Keystore.MAX_LABEL_LENGTH - (Integer.toString(max).length() + 1)) + " " + max);
            } else {
                newKeystore.setLabel(newKeystore.getLabel() + " " + max);
            }
        }

        return max;
    }

    public Wallet copy() {
        return copy(true);
    }

    public Wallet copy(boolean includeHistory) {
        Wallet copy = new Wallet(name);
        copy.setId(getId());
        copy.setLabel(label);
        copy.setMasterWallet(masterWallet);
        for(Wallet childWallet : childWallets) {
            Wallet copyChildWallet = childWallet.copy(includeHistory);
            copyChildWallet.setMasterWallet(copy);
            copy.childWallets.add(copyChildWallet);
        }
        copy.setPolicyType(policyType);
        copy.setScriptType(scriptType);
        copy.setDefaultPolicy(defaultPolicy.copy());
        for(Keystore keystore : keystores) {
            copy.getKeystores().add(keystore.copy());
        }
        if(includeHistory) {
            for(WalletNode node : purposeNodes) {
                copy.purposeNodes.add(node.copy(copy));
            }
            for(Sha256Hash hash : transactions.keySet()) {
                copy.transactions.put(hash, transactions.get(hash));
            }
            for(String entry : detachedLabels.keySet()) {
                copy.detachedLabels.put(entry, detachedLabels.get(entry));
            }
            for(Sha256Hash hash : utxoMixes.keySet()) {
                copy.utxoMixes.put(hash, utxoMixes.get(hash));
            }
        }
        copy.setWalletConfig(walletConfig == null ? null : walletConfig.copy());
        copy.setMixConfig(mixConfig == null ? null : mixConfig.copy());
        copy.walletTables.putAll(walletTables);
        copy.setStoredBlockHeight(getStoredBlockHeight());
        copy.gapLimit = gapLimit;
        copy.watchLast = watchLast;
        copy.birthDate = birthDate;
        copy.birthHeight = birthHeight;
        copy.silentPaymentAddresses.putAll(silentPaymentAddresses);
        copy.externalOutputLabels.putAll(externalOutputLabels);
        copy.fiatRates.putAll(fiatRates);

        return copy;
    }

    public boolean containsMasterPrivateKeys() {
        for(Keystore keystore : keystores) {
            if(keystore.hasMasterPrivateKey()) {
                return true;
            }
        }

        return false;
    }

    public boolean containsSource(KeystoreSource keystoreSource) {
        for(Keystore keystore : keystores) {
            if(keystoreSource.equals(keystore.getSource())) {
                return true;
            }
        }

        return false;
    }

    public boolean isEncrypted() {
        for(Keystore keystore : keystores) {
            if(keystore.isEncrypted()) {
                return true;
            }
        }

        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.isNested() && childWallet.isEncrypted()) {
                return true;
            }
        }

        return false;
    }

    public void encrypt(Key key) {
        for(Keystore keystore : keystores) {
            keystore.encrypt(key);
        }

        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.isNested()) {
                childWallet.encrypt(key);
            }
        }
    }

    public void decrypt(CharSequence password) {
        for(Keystore keystore : keystores) {
            keystore.decrypt(password);
        }

        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.isNested()) {
                childWallet.decrypt(password);
            }
        }
    }

    public void decrypt(Key key) {
        for(Keystore keystore : keystores) {
            keystore.decrypt(key);
        }

        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.isNested()) {
                childWallet.decrypt(key);
            }
        }
    }

    public void clearPrivate() {
        for(Keystore keystore : keystores) {
            keystore.clearPrivate();
        }

        for(Wallet childWallet : getChildWallets()) {
            if(childWallet.isNested()) {
                childWallet.clearPrivate();
            }
        }
    }

    @Override
    public int compareTo(Wallet other) {
        if(isMasterWallet() && !other.isMasterWallet()) {
            return -1;
        }

        if(!isMasterWallet() && other.isMasterWallet()) {
            return 1;
        }

        if(getStandardAccountType() != null && other.getStandardAccountType() != null) {
            int standardAccountDiff = getStandardAccountType().ordinal() - other.getStandardAccountType().ordinal();
            if(standardAccountDiff != 0) {
                return standardAccountDiff;
            }
        }

        int accountIndexDiff = getAccountIndex() - other.getAccountIndex();
        if(accountIndexDiff != 0) {
            return accountIndexDiff;
        }

        if(name != null && other.name != null) {
            return name.compareTo(other.name);
        }

        return 0;
    }

    @Override
    public String toString() {
        return getFullName();
    }
}
