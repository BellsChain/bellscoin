// Copyright (c) 2015-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/wallettests.h>
#include <qt/test/util.h>

#include <wallet/coincontrol.h>
#include <addresstype.h>
#include <interfaces/chain.h>
#include <interfaces/node.h>
#include <key_io.h>
#include <outputtype.h>
#include <pq/pq_scheme.h>
#include <pq/pqhd_kdf.h>
#include <qt/addresstablemodel.h>
#include <qt/askpassphrasedialog.h>
#include <qt/bitcoinamountfield.h>
#include <qt/bitcoinunits.h>
#include <qt/clientmodel.h>
#include <qt/optionsmodel.h>
#include <qt/overviewpage.h>
#include <qt/platformstyle.h>
#include <qt/qvalidatedlineedit.h>
#include <qt/receivecoinsdialog.h>
#include <qt/receiverequestdialog.h>
#include <qt/recentrequeststablemodel.h>
#include <qt/sendcoinsdialog.h>
#include <qt/sendcoinsentry.h>
#include <qt/transactiontablemodel.h>
#include <qt/transactionview.h>
#include <qt/walletmodel.h>
#include <script/solver.h>
#include <test/util/setup_common.h>
#include <validation.h>
#include <wallet/crypter.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>

#include <chrono>
#include <memory>

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QObject>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>
#include <QTextEdit>
#include <QListView>
#include <QDialogButtonBox>

using wallet::CAddressBookData;
using wallet::CKeyingMaterial;
using wallet::DescriptorScriptPubKeyMan;
using wallet::ScriptPubKeyMan;
using wallet::AddWallet;
using wallet::CWallet;
using wallet::CreateMockableWalletDatabase;
using wallet::RemoveWallet;
using wallet::WALLET_FLAG_DESCRIPTORS;
using wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS;
using wallet::WalletContext;
using wallet::WalletDescriptor;
using wallet::WalletRescanReserver;

namespace
{
//! Press "Yes" or "Cancel" buttons in modal send confirmation dialog.
void ConfirmSend(QString* text = nullptr, QMessageBox::StandardButton confirm_type = QMessageBox::Yes)
{
    QTimer::singleShot(0, [text, confirm_type]() {
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (widget->inherits("SendConfirmationDialog")) {
                SendConfirmationDialog* dialog = qobject_cast<SendConfirmationDialog*>(widget);
                if (text) *text = dialog->text();
                QAbstractButton* button = dialog->button(confirm_type);
                button->setEnabled(true);
                button->click();
            }
        }
    });
}

//! Send coins to address and return txid.
Txid SendCoins(CWallet& wallet, SendCoinsDialog& sendCoinsDialog, const CTxDestination& address, CAmount amount,
                  QMessageBox::StandardButton confirm_type = QMessageBox::Yes)
{
    QVBoxLayout* entries = sendCoinsDialog.findChild<QVBoxLayout*>("entries");
    SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
    entry->findChild<QValidatedLineEdit*>("payTo")->setText(QString::fromStdString(EncodeDestination(address)));
    entry->findChild<BitcoinAmountField*>("payAmount")->setValue(amount);
    Txid txid;
    btcsignals::scoped_connection c(wallet.NotifyTransactionChanged.connect([&txid](const Txid& hash, ChangeType status) {
        if (status == CT_NEW) txid = hash;
    }));
    ConfirmSend(/*text=*/nullptr, confirm_type);
    bool invoked = QMetaObject::invokeMethod(&sendCoinsDialog, "sendButtonClicked", Q_ARG(bool, false));
    assert(invoked);
    return txid;
}

//! Find index of txid in transaction list.
QModelIndex FindTx(const QAbstractItemModel& model, const Txid& txid)
{
    QString hash = QString::fromStdString(txid.ToString());
    int rows = model.rowCount({});
    for (int row = 0; row < rows; ++row) {
        QModelIndex index = model.index(row, 0, {});
        if (model.data(index, TransactionTableModel::TxHashRole) == hash) {
            return index;
        }
    }
    return {};
}

//! Invoke bumpfee on txid and check results.
void BumpFee(TransactionView& view, const Txid& txid, bool expectDisabled, std::string expectError, bool cancel)
{
    QTableView* table = view.findChild<QTableView*>("transactionView");
    QModelIndex index = FindTx(*table->selectionModel()->model(), txid);
    QVERIFY2(index.isValid(), "Could not find BumpFee txid");

    // Select row in table, invoke context menu, and make sure bumpfee action is
    // enabled or disabled as expected.
    QAction* action = view.findChild<QAction*>("bumpFeeAction");
    table->selectionModel()->select(index, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    action->setEnabled(expectDisabled);
    table->customContextMenuRequested({});
    QCOMPARE(action->isEnabled(), !expectDisabled);

    action->setEnabled(true);
    QString text;
    if (expectError.empty()) {
        ConfirmSend(&text, cancel ? QMessageBox::Cancel : QMessageBox::Yes);
    } else {
        ConfirmMessage(&text, 0ms);
    }
    action->trigger();
    QVERIFY(text.indexOf(QString::fromStdString(expectError)) != -1);
}

void CompareBalance(WalletModel& walletModel, CAmount expected_balance, QLabel* balance_label_to_check)
{
    BitcoinUnit unit = walletModel.getOptionsModel()->getDisplayUnit();
    QString balanceComparison = BitcoinUnits::formatWithUnit(unit, expected_balance, false, BitcoinUnits::SeparatorStyle::ALWAYS);
    QCOMPARE(balance_label_to_check->text().trimmed(), balanceComparison);
}

// Verify the 'useAvailableBalance' functionality. With and without manually selected coins.
// Case 1: No coin control selected coins.
// 'useAvailableBalance' should fill the amount edit box with the total available balance
// Case 2: With coin control selected coins.
// 'useAvailableBalance' should fill the amount edit box with the sum of the selected coins values.
void VerifyUseAvailableBalance(SendCoinsDialog& sendCoinsDialog, const WalletModel& walletModel)
{
    // Verify first entry amount and "useAvailableBalance" button
    QVBoxLayout* entries = sendCoinsDialog.findChild<QVBoxLayout*>("entries");
    QVERIFY(entries->count() == 1); // only one entry
    SendCoinsEntry* send_entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
    QVERIFY(send_entry->getValue().amount == 0);
    // Now click "useAvailableBalance", check updated balance (the entire wallet balance should be set)
    Q_EMIT send_entry->useAvailableBalance(send_entry);
    QVERIFY(send_entry->getValue().amount == walletModel.getCachedBalance().balance);

    // Now manually select two coins and click on "useAvailableBalance". Then check updated balance
    // (only the sum of the selected coins should be set).
    int COINS_TO_SELECT = 2;
    auto coins = walletModel.wallet().listCoins();
    CAmount sum_selected_coins = 0;
    int selected = 0;
    QVERIFY(coins.size() == 1); // context check, coins received only on one destination
    for (const auto& [outpoint, tx_out] : coins.begin()->second) {
        sendCoinsDialog.getCoinControl()->Select(outpoint);
        sum_selected_coins += tx_out.txout.nValue;
        if (++selected == COINS_TO_SELECT) break;
    }
    QVERIFY(selected == COINS_TO_SELECT);

    // Now that we have 2 coins selected, "useAvailableBalance" should update the balance label only with
    // the sum of them.
    Q_EMIT send_entry->useAvailableBalance(send_entry);
    QVERIFY(send_entry->getValue().amount == sum_selected_coins);
}

void SyncUpWallet(const std::shared_ptr<CWallet>& wallet, interfaces::Node& node)
{
    WalletRescanReserver reserver(*wallet);
    reserver.reserve();
    CWallet::ScanResult result = wallet->ScanForWalletTransactions(Params().GetConsensus().hashGenesisBlock, /*start_height=*/0, /*max_height=*/{}, reserver, /*save_progress=*/false);
    QCOMPARE(result.status, CWallet::ScanResult::SUCCESS);
    QCOMPARE(result.last_scanned_block, WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip()->GetBlockHash()));
    QVERIFY(result.last_failed_block.IsNull());
}

//! quantum_keys: Bells: as a new wallet has them. Without them the wallet is as 3.x made it.
std::shared_ptr<CWallet> SetupDescriptorsWallet(interfaces::Node& node, TestChain100Setup& test, bool watch_only = false, bool quantum_keys = true)
{
    std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(node.context()->chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    if (watch_only) {
        wallet->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    } else if (quantum_keys) {
        wallet->SetupDescriptorScriptPubKeyMans();
    } else {
        Assert(RunWithinTxn(wallet->GetDatabase(), "usual descriptors", [&](wallet::WalletBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            wallet->SetupOwnDescriptorScriptPubKeyMans(batch);
            return true;
        }));
    }

    // Add the coinbase key
    FlatSigningProvider provider;
    std::string error;
    std::string key_str;
    if (watch_only) {
        key_str = HexStr(test.coinbaseKey.GetPubKey());
    } else {
        key_str = EncodeSecret(test.coinbaseKey);
    }
    auto descs = Parse("combo(" + key_str + ")", provider, error, /* require_checksum=*/ false);
    assert(!descs.empty());
    assert(descs.size() == 1);
    auto& desc = descs.at(0);
    WalletDescriptor w_desc(std::move(desc), 0, 0, 1, 1);
    Assert(wallet->AddWalletDescriptor(w_desc, provider, "", false));
    const PKHash dest{test.coinbaseKey.GetPubKey()};
    wallet->SetAddressBook(dest, "", wallet::AddressPurpose::RECEIVE);
    wallet->SetLastBlockProcessed(105, WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip()->GetBlockHash()));
    SyncUpWallet(wallet, node);
    wallet->SetBroadcastTransactions(true);
    return wallet;
}

struct MiniGUI {
public:
    SendCoinsDialog sendCoinsDialog;
    TransactionView transactionView;
    OptionsModel optionsModel;
    std::unique_ptr<ClientModel> clientModel;
    std::unique_ptr<WalletModel> walletModel;

    MiniGUI(interfaces::Node& node, const PlatformStyle* platformStyle) : sendCoinsDialog(platformStyle), transactionView(platformStyle), optionsModel(node) {
        bilingual_str error;
        QVERIFY(optionsModel.Init(error));
        clientModel = std::make_unique<ClientModel>(node, &optionsModel);
    }

    void initModelForWallet(interfaces::Node& node, const std::shared_ptr<CWallet>& wallet, const PlatformStyle* platformStyle)
    {
        WalletContext& context = *node.walletLoader().context();
        AddWallet(context, wallet);
        walletModel = std::make_unique<WalletModel>(interfaces::MakeWallet(context, wallet), *clientModel, platformStyle);
        RemoveWallet(context, wallet, /* load_on_start= */ std::nullopt);
        sendCoinsDialog.setModel(walletModel.get());
        transactionView.setModel(walletModel.get());
    }

};

//! Simple qt wallet tests.
//
// Test widgets can be debugged interactively calling show() on them and
// manually running the event loop, e.g.:
//
//     sendCoinsDialog.show();
//     QEventLoop().exec();
//
// This also requires overriding the default minimal Qt platform:
//
//     QT_QPA_PLATFORM=xcb     build/bin/test_bells-qt  # Linux
//     QT_QPA_PLATFORM=windows build/bin/test_bells-qt  # Windows
//     QT_QPA_PLATFORM=cocoa   build/bin/test_bells-qt  # macOS
void TestGUI(interfaces::Node& node, const std::shared_ptr<CWallet>& wallet)
{
    // Create widgets for sending coins and listing transactions.
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    MiniGUI mini_gui(node, platformStyle.get());
    mini_gui.initModelForWallet(node, wallet, platformStyle.get());
    WalletModel& walletModel = *mini_gui.walletModel;
    SendCoinsDialog& sendCoinsDialog = mini_gui.sendCoinsDialog;
    TransactionView& transactionView = mini_gui.transactionView;

    // Update walletModel cached balance which will trigger an update for the 'labelBalance' QLabel.
    walletModel.pollBalanceChanged();
    // Check balance in send dialog
    CompareBalance(walletModel, walletModel.wallet().getBalance(), sendCoinsDialog.findChild<QLabel*>("labelBalance"));

    // Check 'UseAvailableBalance' functionality
    VerifyUseAvailableBalance(sendCoinsDialog, walletModel);

    // Send two transactions, and verify they are added to transaction list.
    TransactionTableModel* transactionTableModel = walletModel.getTransactionTableModel();
    QCOMPARE(transactionTableModel->rowCount({}), 105);
    // VerifyUseAvailableBalance() left two coinbase outputs selected. On this chain
    // they are 2 BEL each (Bitcoin's test sends 5 and 10 from two outputs of 50), so
    // the first payment must fit into 4 BEL. The dialog clears the selection after it.
    Txid txid1 = SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 1 * COIN);
    Txid txid2 = SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 3 * COIN);
    // Transaction table model updates on a QueuedConnection, so process events to ensure it's updated.
    qApp->processEvents();
    QCOMPARE(transactionTableModel->rowCount({}), 107);
    QVERIFY(FindTx(*transactionTableModel, txid1).isValid());
    QVERIFY(FindTx(*transactionTableModel, txid2).isValid());

    // Call bumpfee. Test canceled fullrbf bump, canceled bip-125-rbf bump, passing bump, and then failing bump.
    BumpFee(transactionView, txid1, /*expectDisabled=*/false, /*expectError=*/{}, /*cancel=*/true);
    BumpFee(transactionView, txid2, /*expectDisabled=*/false, /*expectError=*/{}, /*cancel=*/true);
    BumpFee(transactionView, txid2, /*expectDisabled=*/false, /*expectError=*/{}, /*cancel=*/false);
    BumpFee(transactionView, txid2, /*expectDisabled=*/true, /*expectError=*/"already bumped", /*cancel=*/false);

    // Check current balance on OverviewPage
    OverviewPage overviewPage(platformStyle.get());
    overviewPage.setWalletModel(&walletModel);
    walletModel.pollBalanceChanged(); // Manual balance polling update
    CompareBalance(walletModel, walletModel.wallet().getBalance(), overviewPage.findChild<QLabel*>("labelBalance"));

    // Check Request Payment button
    ReceiveCoinsDialog receiveCoinsDialog(platformStyle.get());
    receiveCoinsDialog.setModel(&walletModel);
    RecentRequestsTableModel* requestTableModel = walletModel.getRecentRequestsTableModel();

    // Label input
    QLineEdit* labelInput = receiveCoinsDialog.findChild<QLineEdit*>("reqLabel");
    labelInput->setText("TEST_LABEL_1");

    // Amount input
    BitcoinAmountField* amountInput = receiveCoinsDialog.findChild<BitcoinAmountField*>("reqAmount");
    amountInput->setValue(1);

    // Message input
    QLineEdit* messageInput = receiveCoinsDialog.findChild<QLineEdit*>("reqMessage");
    messageInput->setText("TEST_MESSAGE_1");
    int initialRowCount = requestTableModel->rowCount({});
    QPushButton* requestPaymentButton = receiveCoinsDialog.findChild<QPushButton*>("receiveButton");
    requestPaymentButton->click();
    QString address;
    for (QWidget* widget : QApplication::topLevelWidgets()) {
        if (widget->inherits("ReceiveRequestDialog")) {
            ReceiveRequestDialog* receiveRequestDialog = qobject_cast<ReceiveRequestDialog*>(widget);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("payment_header")->text(), QString("Payment information"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("uri_tag")->text(), QString("URI:"));
            QString uri = receiveRequestDialog->QObject::findChild<QLabel*>("uri_content")->text();
            QCOMPARE(uri.count("bells:"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("address_tag")->text(), QString("Address:"));
            QVERIFY(address.isEmpty());
            address = receiveRequestDialog->QObject::findChild<QLabel*>("address_content")->text();
            QVERIFY(!address.isEmpty());

            QCOMPARE(uri.count("amount=0.00000001"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("amount_tag")->text(), QString("Amount:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("amount_content")->text(), QString::fromStdString("0.00000001 " + CURRENCY_UNIT));

            QCOMPARE(uri.count("label=TEST_LABEL_1"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("label_tag")->text(), QString("Label:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("label_content")->text(), QString("TEST_LABEL_1"));

            QCOMPARE(uri.count("message=TEST_MESSAGE_1"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("message_tag")->text(), QString("Message:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("message_content")->text(), QString("TEST_MESSAGE_1"));
        }
    }

    // Clear button
    QPushButton* clearButton = receiveCoinsDialog.findChild<QPushButton*>("clearButton");
    clearButton->click();
    QCOMPARE(labelInput->text(), QString(""));
    QCOMPARE(amountInput->value(), CAmount(0));
    QCOMPARE(messageInput->text(), QString(""));

    // Check addition to history
    int currentRowCount = requestTableModel->rowCount({});
    QCOMPARE(currentRowCount, initialRowCount+1);

    // Check addition to wallet
    std::vector<std::string> requests = walletModel.wallet().getAddressReceiveRequests();
    QCOMPARE(requests.size(), size_t{1});
    RecentRequestEntry entry;
    SpanReader{MakeByteSpan(requests[0])} >> entry;
    QCOMPARE(entry.nVersion, int{1});
    QCOMPARE(entry.id, int64_t{1});
    QVERIFY(entry.date.isValid());
    QCOMPARE(entry.recipient.address, address);
    QCOMPARE(entry.recipient.label, QString{"TEST_LABEL_1"});
    QCOMPARE(entry.recipient.amount, CAmount{1});
    QCOMPARE(entry.recipient.message, QString{"TEST_MESSAGE_1"});
    QCOMPARE(entry.recipient.sPaymentRequest, std::string{});
    QCOMPARE(entry.recipient.authenticatedMerchant, QString{});

    // Check Remove button
    QTableView* table = receiveCoinsDialog.findChild<QTableView*>("recentRequestsView");
    table->selectRow(currentRowCount-1);
    QPushButton* removeRequestButton = receiveCoinsDialog.findChild<QPushButton*>("removeRequestButton");
    removeRequestButton->click();
    QCOMPARE(requestTableModel->rowCount({}), currentRowCount-1);

    // Check removal from wallet
    QCOMPARE(walletModel.wallet().getAddressReceiveRequests().size(), size_t{0});
}

void TestGUIWatchOnly(interfaces::Node& node, TestChain100Setup& test)
{
    const std::shared_ptr<CWallet>& wallet = SetupDescriptorsWallet(node, test, /*watch_only=*/true);

    // Create widgets and init models
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    MiniGUI mini_gui(node, platformStyle.get());
    mini_gui.initModelForWallet(node, wallet, platformStyle.get());
    WalletModel& walletModel = *mini_gui.walletModel;
    SendCoinsDialog& sendCoinsDialog = mini_gui.sendCoinsDialog;

    // Update walletModel cached balance which will trigger an update for the 'labelBalance' QLabel.
    walletModel.pollBalanceChanged();
    // Check balance in send dialog
    CompareBalance(walletModel, walletModel.wallet().getBalances().balance,
                   sendCoinsDialog.findChild<QLabel*>("labelBalance"));

    // Set change address
    sendCoinsDialog.getCoinControl()->destChange = PKHash{test.coinbaseKey.GetPubKey()};

    // Time to reject "save" PSBT dialog ('SendCoins' locks the main thread until the dialog receives the event).
    QTimer timer;
    timer.setInterval(500);
    QObject::connect(&timer, &QTimer::timeout, [&](){
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (widget->inherits("QMessageBox") && widget->objectName().compare("psbt_copied_message") == 0) {
                QMessageBox* dialog = qobject_cast<QMessageBox*>(widget);
                QAbstractButton* button = dialog->button(QMessageBox::Discard);
                button->setEnabled(true);
                button->click();
                timer.stop();
                break;
            }
        }
    });
    timer.start(500);

    // Send tx and verify PSBT copied to the clipboard.
    SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 5 * COIN, QMessageBox::Save);
    const std::string& psbt_string = QApplication::clipboard()->text().toStdString();
    QVERIFY(!psbt_string.empty());

    // Decode psbt
    std::optional<std::vector<unsigned char>> decoded_psbt = DecodeBase64(psbt_string);
    QVERIFY(decoded_psbt);
    util::Result<PartiallySignedTransaction> psbt = DecodeRawPSBT(MakeByteSpan(*decoded_psbt));
    QVERIFY(psbt);
}

//! The address the dialog of a new payment request shows; the dialog is closed.
QString TakeRequestedAddress()
{
    QString address;
    for (QWidget* widget : QApplication::topLevelWidgets()) {
        if (!widget->inherits("ReceiveRequestDialog") || widget->isHidden()) continue;
        address = widget->findChild<QLabel*>("address_content")->text();
        widget->close();
    }
    qApp->processEvents();
    return address;
}

//! Bells: the post-quantum address types and the list of signature schemes in the receive dialog.
void TestQuantumReceive(interfaces::Node& node, TestChain100Setup& test)
{
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    const int quantum{static_cast<int>(OutputType::QUANTUM)};
    const int hybrid{static_cast<int>(OutputType::QUANTUM_HYBRID)};

    // A wallet without post-quantum descriptors, as 3.x made it: the types are not offered, and there is no list of schemes.
    {
        const std::shared_ptr<CWallet> old_wallet = SetupDescriptorsWallet(node, test, /*watch_only=*/false, /*quantum_keys=*/false);
        MiniGUI old_gui(node, platformStyle.get());
        old_gui.initModelForWallet(node, old_wallet, platformStyle.get());
        ReceiveCoinsDialog dialog(platformStyle.get());
        dialog.setModel(old_gui.walletModel.get());
        QComboBox* types = dialog.findChild<QComboBox*>("addressType");
        QCOMPARE(types->count(), 4);
        QCOMPARE(types->findData(quantum), -1);
        QCOMPARE(types->findData(hybrid), -1);
        QVERIFY(dialog.findChild<QComboBox*>("schemeCombo")->isHidden());
        QVERIFY(!old_gui.walletModel->wallet().getQuantumScheme(OutputType::QUANTUM));
    }

    // A wallet as it is created: it has the descriptors of both types, of ML-DSA-44.
    const std::shared_ptr<CWallet> wallet = SetupDescriptorsWallet(node, test);
    MiniGUI mini_gui(node, platformStyle.get());
    mini_gui.initModelForWallet(node, wallet, platformStyle.get());
    WalletModel& walletModel = *mini_gui.walletModel;
    QVERIFY(walletModel.wallet().getQuantumScheme(OutputType::QUANTUM) == std::optional<uint8_t>{pq::kSchemePrefixMLDSA44});
    QVERIFY(walletModel.wallet().getQuantumScheme(OutputType::QUANTUM_HYBRID) == std::optional<uint8_t>{pq::kSchemePrefixMLDSA44});
    {
        // The dialog of a new wallet offers the types without another step.
        ReceiveCoinsDialog dialog(platformStyle.get());
        dialog.setModel(&walletModel);
        QCOMPARE(dialog.findChild<QComboBox*>("addressType")->count(), 6);
    }
    // The other type is switched to ML-DSA-65, so that the two differ below.
    uint256 quantum_id, quantum_change_id;
    {
        LOCK(wallet->cs_wallet);
        wallet->m_keypool_size = 3;
        quantum_id = Assert(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/false))->GetID();
        quantum_change_id = Assert(wallet->GetScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/true))->GetID();
        for (const bool internal : {false, true}) {
            const auto other{wallet->GetQuantumScriptPubKeyMan(OutputType::QUANTUM_HYBRID, internal, pq::kSchemePrefixMLDSA65, /*create=*/true)};
            QVERIFY(other.has_value());
            wallet->AddActiveScriptPubKeyMan((*other)->GetID(), OutputType::QUANTUM_HYBRID, internal);
        }
    }
    QVERIFY(walletModel.wallet().getQuantumScheme(OutputType::QUANTUM) == std::optional<uint8_t>{pq::kSchemePrefixMLDSA44});
    QVERIFY(walletModel.wallet().getQuantumScheme(OutputType::QUANTUM_HYBRID) == std::optional<uint8_t>{pq::kSchemePrefixMLDSA65});

    ReceiveCoinsDialog dialog(platformStyle.get());
    dialog.setModel(&walletModel);
    QComboBox* types = dialog.findChild<QComboBox*>("addressType");
    QComboBox* schemes = dialog.findChild<QComboBox*>("schemeCombo");
    QPushButton* request = dialog.findChild<QPushButton*>("receiveButton");
    QCOMPARE(types->count(), 6);
    QCOMPARE(types->itemText(types->findData(quantum)), QString("Post-quantum"));
    QCOMPARE(types->itemText(types->findData(hybrid)), QString("Post-quantum hybrid"));
    // The usual type of the wallet is selected, and the list of schemes is hidden for it.
    QCOMPARE(types->currentData().toInt(), static_cast<int>(walletModel.wallet().getDefaultAddressType()));
    QVERIFY(schemes->isHidden());
    QCOMPARE(schemes->count(), 0);

    // The scriptPubKey manager that an address of the wallet belongs to, and its scheme.
    const auto owner{[&](const QString& address) {
        LOCK(wallet->cs_wallet);
        const CTxDestination dest{DecodeDestination(address.toStdString())};
        Assert(std::holds_alternative<WitnessV2ScriptHash>(dest));
        const std::set<ScriptPubKeyMan*> managers{wallet->GetScriptPubKeyMans(GetScriptForDestination(dest))};
        Assert(managers.size() == 1);
        auto* manager{dynamic_cast<DescriptorScriptPubKeyMan*>(*managers.begin())};
        return std::pair{manager->GetID(), *Assert(manager->GetQuantumScheme())};
    }};
    const auto label_of{[&](const QString& address) {
        LOCK(wallet->cs_wallet);
        const CAddressBookData* entry{wallet->FindAddressBookEntry(DecodeDestination(address.toStdString()))};
        return entry ? QString::fromStdString(entry->GetLabel()) : QString("no entry");
    }};

    // The post-quantum type: the list of schemes appears, with the scheme of the wallet first.
    types->setCurrentIndex(types->findData(quantum));
    QVERIFY(!schemes->isHidden());
    QCOMPARE(schemes->count(), 6);
    QCOMPARE(schemes->currentIndex(), 0);
    QCOMPARE(schemes->itemText(0), QString("Wallet default (ML-DSA-44)"));
    QVERIFY(!schemes->itemData(0).isValid());
    const QStringList names{"Falcon-512", "Falcon-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};
    for (int i = 0; i < 5; ++i) {
        QCOMPARE(schemes->itemText(i + 1), names[i]);
        QCOMPARE(schemes->itemData(i + 1).toInt(), 7 + i);
    }

    // An address with the scheme of the wallet.
    dialog.findChild<QLineEdit*>("reqLabel")->setText("QUANTUM_1");
    request->click();
    const QString usual{TakeRequestedAddress()};
    QVERIFY(usual.startsWith("bcrt1z"));
    QVERIFY(owner(usual) == (std::pair{quantum_id, uint8_t{pq::kSchemePrefixMLDSA44}}));
    QCOMPARE(label_of(usual), QString("QUANTUM_1"));

    // An address with another scheme: from a descriptor of its own, and the wallet goes on with its scheme.
    schemes->setCurrentIndex(schemes->findData(static_cast<int>(pq::kSchemePrefixFalcon512)));
    dialog.findChild<QLineEdit*>("reqLabel")->setText("QUANTUM_2");
    request->click();
    const QString falcon{TakeRequestedAddress()};
    QVERIFY(falcon.startsWith("bcrt1z"));
    QVERIFY(falcon != usual);
    const auto falcon_owner{owner(falcon)};
    QCOMPARE(falcon_owner.second, uint8_t{pq::kSchemePrefixFalcon512});
    QVERIFY(falcon_owner.first != quantum_id && falcon_owner.first != quantum_change_id);
    QCOMPARE(label_of(falcon), QString("QUANTUM_2"));
    QVERIFY(walletModel.wallet().getQuantumScheme(OutputType::QUANTUM) == std::optional<uint8_t>{pq::kSchemePrefixMLDSA44});
    // After a request the list is back at the scheme of the wallet, and the type stays.
    QCOMPARE(schemes->currentIndex(), 0);
    QCOMPARE(types->currentData().toInt(), quantum);
    request->click();
    const QString next{TakeRequestedAddress()};
    QVERIFY(next != usual);
    QVERIFY(owner(next) == (std::pair{quantum_id, uint8_t{pq::kSchemePrefixMLDSA44}}));
    // The scheme of the wallet picked by its name is the same as leaving the choice to the wallet.
    schemes->setCurrentIndex(schemes->findData(static_cast<int>(pq::kSchemePrefixMLDSA44)));
    request->click();
    QVERIFY(owner(TakeRequestedAddress()) == (std::pair{quantum_id, uint8_t{pq::kSchemePrefixMLDSA44}}));

    // The hybrid type has its own scheme.
    types->setCurrentIndex(types->findData(hybrid));
    QVERIFY(!schemes->isHidden());
    QCOMPARE(schemes->count(), 6);
    QCOMPARE(schemes->itemText(0), QString("Wallet default (ML-DSA-65)"));
    request->click();
    const QString hybrid_address{TakeRequestedAddress()};
    QVERIFY(hybrid_address.startsWith("bcrt1z"));
    QCOMPARE(owner(hybrid_address).second, uint8_t{pq::kSchemePrefixMLDSA65});
    schemes->setCurrentIndex(schemes->findData(static_cast<int>(pq::kSchemePrefixMLDSA87)));
    request->click();
    QCOMPARE(owner(TakeRequestedAddress()).second, uint8_t{pq::kSchemePrefixMLDSA87});

    // Back to a usual type: the list is hidden and empty, and the address is of that type.
    types->setCurrentIndex(types->findData(static_cast<int>(OutputType::BECH32)));
    QVERIFY(schemes->isHidden());
    QCOMPARE(schemes->count(), 0);
    request->click();
    QVERIFY(TakeRequestedAddress().startsWith("bcrt1q"));

    // What the wallet says when it gives no address reaches the dialog.
    AddressTableModel* addresses = walletModel.getAddressTableModel();
    QVERIFY(addresses->addRow(AddressTableModel::Receive, "", "", OutputType::BECH32, pq::kSchemePrefixMLDSA44).isEmpty());
    QCOMPARE(addresses->getEditStatus(), AddressTableModel::KEY_GENERATION_FAILURE);
    QCOMPARE(addresses->getLastError(), QString("A signature scheme is chosen for the post-quantum address types only"));
    QVERIFY(!addresses->addRow(AddressTableModel::Receive, "", "", OutputType::QUANTUM, pq::kSchemePrefixMLDSA65).isEmpty());
    QCOMPARE(addresses->getEditStatus(), AddressTableModel::OK);
    QVERIFY(addresses->getLastError().isEmpty());
}

//! Bells: an encrypted wallet from before post-quantum keys gets them when it is unlocked in the GUI, and the user is told.
void TestQuantumUnlock(interfaces::Node& node, TestChain100Setup& test)
{
    const std::shared_ptr<CWallet> wallet = SetupDescriptorsWallet(node, test, /*watch_only=*/false, /*quantum_keys=*/false);
    wallet->m_quantum_keys = false;
    QVERIFY(wallet->EncryptWallet("passphrase"));
    wallet->m_quantum_keys = true;
    QVERIFY(WITH_LOCK(wallet->cs_wallet, return wallet->LacksQuantumKeys()));
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    MiniGUI mini_gui(node, platformStyle.get());
    mini_gui.initModelForWallet(node, wallet, platformStyle.get());
    WalletModel& walletModel = *mini_gui.walletModel;
    QCOMPARE(walletModel.getEncryptionStatus(), WalletModel::Locked);

    // Fills in the dialog and confirms it. message: the text of the message box that it showed, if any.
    const QString no_box{"no message box"};
    const auto unlock{[&](const QString& passphrase, QString& message) {
        message = no_box;
        AskPassphraseDialog dialog(AskPassphraseDialog::Unlock, nullptr);
        dialog.setModel(&walletModel);
        dialog.findChild<QLineEdit*>("passEdit1")->setText(passphrase);
        ConfirmMessage(&message, 0ms);
        dialog.accept();
        QApplication::processEvents(); // without a message box the timer is still to run
        return dialog.result();
    }};

    QString message;
    QCOMPARE(unlock("another passphrase", message), int{QDialog::Rejected});
    QCOMPARE(message, QString("Error: The wallet passphrase entered was incorrect."));
    QVERIFY(WITH_LOCK(wallet->cs_wallet, return wallet->LacksQuantumKeys()));
    QCOMPARE(walletModel.getEncryptionStatus(), WalletModel::Locked);

    QCOMPARE(unlock("passphrase", message), int{QDialog::Accepted});
    QVERIFY2(message.startsWith("Post-quantum keys were added to the wallet \"default wallet\". Make a new backup of it: earlier backups do not contain these keys. "
                                "Version 3 cannot open the wallet any more; a copy of the wallet file as it was before is at \""), qPrintable(message));
    QVERIFY(message.endsWith(".pre-quantum.bak\"."));
    QCOMPARE(walletModel.getEncryptionStatus(), WalletModel::Unlocked);
    QCOMPARE(WITH_LOCK(wallet->cs_wallet, return wallet->GetActiveQuantumTypes().size()), size_t{4});
    {
        // The receive dialog offers the types now
        ReceiveCoinsDialog dialog(platformStyle.get());
        dialog.setModel(&walletModel);
        QCOMPARE(dialog.findChild<QComboBox*>("addressType")->count(), 6);
    }

    // The next unlock says nothing
    wallet->Lock();
    QCOMPARE(unlock("passphrase", message), int{QDialog::Accepted});
    QCOMPARE(message, no_box);
    QCOMPARE(WITH_LOCK(wallet->cs_wallet, return wallet->GetAllScriptPubKeyMans().size()), size_t{4 * OUTPUT_TYPES.size() + 4 + 1});
}

void TestGUI(interfaces::Node& node)
{
    // Set up wallet and chain with 105 blocks (5 mature blocks for spending).
    TestChain100Setup test;
    for (int i = 0; i < 5; ++i) {
        test.CreateAndProcessBlock({}, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));
    }
    auto wallet_loader = interfaces::MakeWalletLoader(*test.m_node.chain, *Assert(test.m_node.args));
    test.m_node.wallet_loader = wallet_loader.get();
    node.setContext(&test.m_node);

    // "Full" GUI tests, use descriptor wallet
    const std::shared_ptr<CWallet>& desc_wallet = SetupDescriptorsWallet(node, test);
    TestGUI(node, desc_wallet);

    // Legacy watch-only wallet test
    // Verify PSBT creation.
    TestGUIWatchOnly(node, test);

    // Bells: post-quantum address types in the receive dialog
    TestQuantumReceive(node, test);

    // Bells: post-quantum keys for an encrypted wallet from before them
    TestQuantumUnlock(node, test);
}

} // namespace

void WalletTests::walletTests()
{
    TestGUI(m_node);
}
