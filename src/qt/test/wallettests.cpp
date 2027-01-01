// Copyright (c) 2015-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/wallettests.h>
#include <qt/test/util.h>

#include <sync.h>
#include <util/btcsignals.h>

#include <wallet/coincontrol.h>
#include <addresstype.h>
#include <index/blockfilterindex.h>
#include <interfaces/chain.h>
#include <interfaces/handler.h>
#include <interfaces/node.h>
#include <node/interface_ui.h>
#include <key_io.h>
#include <outputtype.h>
#include <pq/pq_scheme.h>
#include <pq/pqhd_kdf.h>
#include <qt/addresstablemodel.h>
#include <qt/askpassphrasedialog.h>
#include <qt/bitcoinamountfield.h>
#include <qt/bitcoinunits.h>
#include <qt/clientmodel.h>
#include <qt/coincontroldialog.h>
#include <qt/createwalletdialog.h>
#include <qt/optionsdialog.h>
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
#include <qt/walletcontroller.h>
#include <qt/walletmodel.h>
#include <qt/walletview.h>
#include <script/solver.h>
#include <test/util/setup_common.h>
#include <validation.h>
#include <wallet/crypter.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <chrono>
#include <future>
#include <memory>
#include <tuple>

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QGroupBox>
#include <QLabel>
#include <QLineEdit>
#include <QObject>
#include <QPointer>
#include <QProgressBar>
#include <QProgressDialog>
#include <QPushButton>
#include <QRadioButton>
#include <QStringList>
#include <QTimer>
#include <QVBoxLayout>
#include <QTextEdit>
#include <QThread>
#include <QTreeWidget>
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

void TestCustomFee(SendCoinsDialog& dialog)
{
    auto* const custom = dialog.findChild<BitcoinAmountField*>("customFee");
    auto* const estimate = dialog.findChild<QLabel*>("labelSmartFee");
    const QString recommended{estimate->text()};
    const CAmount previous{custom->value()};
    dialog.findChild<QRadioButton*>("radioCustomFee")->click();
    custom->setValue(previous + 12345);
    const auto rate = dialog.getCoinControl()->m_feerate;
    QVERIFY(rate);
    QVERIFY(QMetaObject::invokeMethod(&dialog, "updateSmartFeeLabel"));
    QCOMPARE(estimate->text(), recommended);
    const auto refreshed = dialog.getCoinControl()->m_feerate;
    custom->setValue(previous);
    dialog.findChild<QRadioButton*>("radioSmartFee")->click();
    QVERIFY(!dialog.getCoinControl()->m_feerate);
    QVERIFY(refreshed == rate);
}

void TestCustomChange(SendCoinsDialog& dialog, WalletModel& wallet)
{
    auto* const check = dialog.findChild<QCheckBox*>("checkBoxCoinControlChange");
    auto* const address = dialog.findChild<QValidatedLineEdit*>("lineEditCoinControlChange");
    auto* const label = dialog.findChild<QLabel*>("labelCoinControlChangeLabel");
    QVERIFY(check && address && label);
    auto* const options = wallet.getOptionsModel();
    const bool enabled{options->getCoinControlFeatures()};
    QVERIFY(options->setOption(OptionsModel::CoinControlFeatures, true));
    const auto destination = wallet.wallet().getNewDestination(OutputType::BECH32, "Change");
    QVERIFY(destination);
    address->setText(QString::fromStdString(EncodeDestination(*destination)));
    check->setChecked(true);
    QVERIFY(dialog.getCoinControl()->destChange == *destination);
    QVERIFY(options->setOption(OptionsModel::CoinControlFeatures, false));
    QVERIFY(options->setOption(OptionsModel::CoinControlFeatures, true));
    QVERIFY(!IsValidDestination(dialog.getCoinControl()->destChange));
    QVERIFY(!check->isChecked());
    QVERIFY(!address->isEnabled());
    QVERIFY(address->text().isEmpty());
    QVERIFY(label->text().isEmpty());
    QVERIFY(options->setOption(OptionsModel::CoinControlFeatures, enabled));
}

void TestCoinControlAmounts(WalletModel& wallet, const PlatformStyle* style)
{
    SendCoinsDialog first{style}, second{style};
    first.setModel(&wallet);
    second.setModel(&wallet);
    const auto coins = wallet.wallet().listCoins();
    QVERIFY(!coins.empty() && !coins.begin()->second.empty());
    const auto& [outpoint, coin] = coins.begin()->second.front();
    first.getCoinControl()->Select(outpoint);
    first.findChild<SendCoinsEntry*>()->setAmount(coin.txout.nValue / 2);
    const auto change = first.findChild<QLabel*>("labelCoinControlChange")->text();
    QVERIFY(!change.isEmpty());
    QVERIFY(!change.startsWith("-"));
    const auto bytes = first.findChild<QLabel*>("labelCoinControlBytes")->text();
    const auto fee = first.findChild<QLabel*>("labelCoinControlFee")->text();
    // Editing another Send form should not change the first form's estimate.
    auto* const extra = second.addEntry();
    extra->findChild<QCheckBox*>("checkboxSubtractFeeFromAmount")->setChecked(true);
    extra->setAmount(COIN);
    second.findChild<SendCoinsEntry*>()->setAmount(coin.txout.nValue + COIN);
    first.findChild<QPushButton*>("pushButtonCoinControl")->click();
    QPointer<CoinControlDialog> inputs;
    for (auto* widget : QApplication::topLevelWidgets()) {
        if (auto* dialog = qobject_cast<CoinControlDialog*>(widget); dialog && dialog->isVisible()) inputs = dialog;
    }
    QVERIFY(inputs);
    const auto estimate = inputs->findChild<QLabel*>("labelCoinControlChange")->text();
    const auto input_bytes = inputs->findChild<QLabel*>("labelCoinControlBytes")->text();
    const auto input_fee = inputs->findChild<QLabel*>("labelCoinControlFee")->text();
    inputs->close();
    QCOMPARE(estimate, change);
    QCOMPARE(input_bytes, bytes);
    QCOMPARE(input_fee, fee);
}

// Verify the 'useAvailableBalance' functionality. With and without manually selected coins.
// Case 1: No coin control selected coins.
// 'useAvailableBalance' should fill the amount edit box with the total available balance
// Case 2: With coin control selected coins.
// 'useAvailableBalance' should fill the amount edit box with the sum of the selected coins values.
void VerifyUseAvailableBalance(SendCoinsDialog& sendCoinsDialog, const WalletModel& walletModel, COutPoint& unspent)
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
    // Reserve the lowest outpoint so that it precedes the spent ones in coin control.
    auto& outputs = coins.begin()->second;
    QVERIFY(outputs.size() > 2);
    std::sort(outputs.begin(), outputs.end(), [](const auto& a, const auto& b) { return std::get<0>(b) < std::get<0>(a); });
    unspent = std::get<0>(outputs.back());
    for (const auto& [outpoint, tx_out] : outputs) {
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
    TestCustomFee(sendCoinsDialog);
    TestCustomChange(sendCoinsDialog, walletModel);
    TestCoinControlAmounts(walletModel, platformStyle.get());

    // Check balance in send dialog
    CompareBalance(walletModel, walletModel.wallet().getBalance(), sendCoinsDialog.findChild<QLabel*>("labelBalance"));

    // Check 'UseAvailableBalance' functionality
    COutPoint unspent;
    VerifyUseAvailableBalance(sendCoinsDialog, walletModel, unspent);

    // Send two transactions, and verify they are added to transaction list.
    TransactionTableModel* transactionTableModel = walletModel.getTransactionTableModel();
    QCOMPARE(transactionTableModel->rowCount({}), 105);
    // VerifyUseAvailableBalance() left two coinbase outputs selected. On this chain
    // they are 2 BEL each (Bitcoin's test sends 5 and 10 from two outputs of 50), so
    // the first payment must fit into 4 BEL. The dialog clears the selection after it.
    Txid txid1 = SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 1 * COIN);

    // Simulate a selection with a missing output, an unspent one, and a spent one, in that order.
    const auto sent = walletModel.wallet().getTx(txid1);
    QVERIFY(sent && !sent->vin.empty());
    wallet::CCoinControl stale;
    stale.Select(COutPoint{});
    stale.Select(unspent);
    stale.Select(sent->vin.front().prevout);
    CoinControlDialog::updateLabels(stale, &walletModel, &sendCoinsDialog);
    QVERIFY(stale.IsSelected(unspent));
    QCOMPARE(stale.ListSelected().size(), 1U);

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
//! scheme: the signature scheme that the dialog shows with it, "not shown" if it shows none.
QString TakeRequestedAddress(QString* scheme = nullptr)
{
    QString address;
    for (QWidget* widget : QApplication::topLevelWidgets()) {
        if (!widget->inherits("ReceiveRequestDialog") || widget->isHidden()) continue;
        address = widget->findChild<QLabel*>("address_content")->text();
        if (scheme) {
            const QLabel* tag{widget->findChild<QLabel*>("scheme_tag")};
            const QLabel* content{widget->findChild<QLabel*>("scheme_content")};
            *scheme = tag->isHidden() != content->isHidden() ? QString("half shown") : content->isHidden() ? QString("not shown") : tag->text() + " " + content->text();
        }
        widget->close();
    }
    qApp->processEvents();
    return address;
}

//! Bells: coin control takes the size of a post-quantum input from the wallet. A witness version
//! that Bells does not have is refused as before.
void TestQuantumCoinControl(interfaces::Node& node, TestChain100Setup& test)
{
    const auto wallet = SetupDescriptorsWallet(node, test);
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    MiniGUI mini_gui(node, platformStyle.get());
    mini_gui.initModelForWallet(node, wallet, platformStyle.get());
    WalletModel& walletModel = *mini_gui.walletModel;
    SendCoinsDialog& send = mini_gui.sendCoinsDialog;
    wallet::CCoinControl& control = *send.getCoinControl();

    // One coin for each scheme of both post-quantum address types, then one of another type.
    WITH_LOCK(wallet->cs_wallet, wallet->m_keypool_size = 2);
    std::vector<CTxDestination> destinations;
    for (const auto scheme : {pq::kSchemePrefixMLDSA44, pq::kSchemePrefixMLDSA65, pq::kSchemePrefixMLDSA87,
                              pq::kSchemePrefixFalcon512, pq::kSchemePrefixFalcon1024}) {
        for (const auto type : {OutputType::QUANTUM, OutputType::QUANTUM_HYBRID}) {
            const auto dest = walletModel.wallet().getNewDestination(type, "", scheme);
            QVERIFY(dest);
            destinations.push_back(*dest);
        }
    }
    const size_t quantum_coins{destinations.size()};
    const auto other = walletModel.wallet().getNewDestination(OutputType::BECH32, "", std::nullopt);
    QVERIFY(other);
    destinations.push_back(*other);

    CMutableTransaction funding;
    funding.vin.emplace_back(COutPoint{Txid{}, 0});
    for (const auto& dest : destinations) funding.vout.emplace_back(COIN, GetScriptForDestination(dest));
    // An output of a witness version that Bells does not have
    funding.vout.emplace_back(COIN, CScript{} << OP_3 << std::vector<unsigned char>(32, 1));
    const auto tx = MakeTransactionRef(funding);
    {
        LOCK(wallet->cs_wallet);
        QVERIFY(wallet->AddToWallet(tx, wallet::TxStateConfirmed{wallet->GetLastBlockHash(), wallet->GetLastBlockHeight(), /*index=*/1}));
    }

    CoinControlDialog dialog(control, &walletModel, platformStyle.get());
    dialog.findChild<QRadioButton*>("radioListMode")->click();
    auto* tree = dialog.findChild<QTreeWidget*>("treeWidget");
    const auto bytes = [](QWidget& widget) {
        const QString text{widget.findChild<QLabel*>("labelCoinControlBytes")->text()};
        return text.startsWith(ASYMP_UTF8) ? text.mid(1).toInt() : -1;
    };
    int previous{0};
    for (size_t i = 0; i < destinations.size(); ++i) {
        const auto items = tree->findItems(QString::fromStdString(EncodeDestination(destinations[i])), Qt::MatchExactly, /*address column=*/3);
        QCOMPARE(items.size(), 1);
        items.front()->setCheckState(/*checkbox column=*/0, Qt::Checked); // threw for a post-quantum coin
        QVERIFY(control.IsSelected(COutPoint(tx->GetHash(), i)));
        const int size{bytes(dialog)};
        if (i < quantum_coins) {
            // What the wallet says of the input, and the byte for the number of its witness items
            const int input{walletModel.wallet().getSignedInputSize(tx->vout[i])};
            QVERIFY(input > 32 + 4 + 1 + 4); // more than the skeleton
            if (i == 0) QVERIFY(size > input);
            if (i > 0) QCOMPARE(size - previous, input + 1);
        } else {
            QVERIFY(size > previous);
        }
        previous = size;
    }
    // The send dialog shows the same
    QVERIFY(QMetaObject::invokeMethod(&send, "coinControlUpdateLabels"));
    QCOMPARE(bytes(send), previous);

    // Witness version 3
    control.Select(COutPoint(tx->GetHash(), destinations.size()));
    QVERIFY_THROWS_EXCEPTION(std::runtime_error, CoinControlDialog::updateLabels(control, &walletModel, &dialog));
    control.UnSelectAll();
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
        // The options dialog has no schemes to set for it
        OptionsDialog options(nullptr, /*enableWallet=*/true);
        options.setClientModel(old_gui.clientModel.get());
        options.setModel(&old_gui.optionsModel);
        options.setWalletModel(old_gui.walletModel.get());
        QVERIFY(!options.findChild<QGroupBox*>("groupBoxQuantumSchemes")->isEnabled());
        QCOMPARE(options.findChild<QComboBox*>("quantumScheme")->count(), 0);
        QCOMPARE(options.findChild<QComboBox*>("quantumHybridScheme")->count(), 0);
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
    QString shown_scheme;
    const QString usual{TakeRequestedAddress(&shown_scheme)};
    QCOMPARE(shown_scheme, QString("Signature scheme: ML-DSA-44"));
    QVERIFY(usual.startsWith("bcrt1z"));
    QVERIFY(owner(usual) == (std::pair{quantum_id, uint8_t{pq::kSchemePrefixMLDSA44}}));
    QCOMPARE(label_of(usual), QString("QUANTUM_1"));

    // An address with another scheme: from a descriptor of its own, and the wallet goes on with its scheme.
    // The keys of that descriptor are made on another thread, with a report of the progress; the
    // button waits for them, and the address is asked for when they exist.
    QVERIFY(!walletModel.wallet().quantumDescriptorMissing(OutputType::QUANTUM, pq::kSchemePrefixMLDSA44));
    QVERIFY(!walletModel.wallet().quantumDescriptorMissing(OutputType::QUANTUM, 12));
    QVERIFY(!walletModel.wallet().quantumDescriptorMissing(OutputType::BECH32, pq::kSchemePrefixFalcon512));
    QVERIFY(walletModel.wallet().quantumDescriptorMissing(OutputType::QUANTUM, pq::kSchemePrefixFalcon512));
    // The window of the wallet shows what the wallet reports. What it showed when each report
    // arrived: the number, whether a window was there, whether that had a button, its number.
    const auto progress_windows{[] {
        QList<QProgressDialog*> windows;
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (auto* window{qobject_cast<QProgressDialog*>(widget)}; window && !window->isHidden()) windows.push_back(window);
        }
        return windows;
    }};
    std::vector<std::tuple<int, bool, bool, int>> shown;
    const QMetaObject::Connection shown_connection{QObject::connect(&walletModel, &WalletModel::showProgress, [&](const QString&, int percent) {
        const auto windows{progress_windows()};
        QProgressDialog* window{windows.size() == 1 ? windows[0] : nullptr};
        shown.emplace_back(percent, window != nullptr, window && window->findChild<QPushButton*>(), window ? window->value() : -1);
    })};
    WalletView view(&walletModel, platformStyle.get(), nullptr); // hears the reports after the function above
    std::vector<std::pair<int, bool>> progress; // the number, and whether it was reported on the thread of the GUI
    Mutex progress_mutex;
    const QThread* const gui_thread{QThread::currentThread()};
    const btcsignals::scoped_connection progress_connection{wallet->ShowProgress.connect([&](const std::string& title, int percent) {
        LOCK(progress_mutex);
        if (title == "[default wallet] Generating post-quantum keys…") progress.emplace_back(percent, QThread::currentThread() == gui_thread);
    })};
    schemes->setCurrentIndex(schemes->findData(static_cast<int>(pq::kSchemePrefixFalcon512)));
    dialog.findChild<QLineEdit*>("reqLabel")->setText("QUANTUM_2");
    request->click();
    QVERIFY(!request->isEnabled());
    QVERIFY(walletModel.makingQuantumKeys());
    QVERIFY(!walletModel.makeQuantumKeys(OutputType::QUANTUM, pq::kSchemePrefixFalcon1024)); // one at a time
    request->click(); // nothing while the keys are made
    QVERIFY(TakeRequestedAddress().isEmpty());
    QTRY_VERIFY(request->isEnabled());
    QVERIFY(!walletModel.makingQuantumKeys());
    {
        LOCK(progress_mutex);
        QVERIFY((progress == std::vector<std::pair<int, bool>>{{0, false}, {33, false}, {66, false}, {99, false}, {100, false}}));
        progress.clear();
    }
    // The window: none before the first report, then one without a button that shows the number
    // of the report before (when the window appears after the first report depends on timing).
    QTRY_COMPARE(shown.size(), size_t{5});
    QVERIFY((shown[0] == std::tuple{0, false, false, -1}));
    QCOMPARE(std::get<0>(shown[1]), 33);
    QVERIFY((shown[2] == std::tuple{66, true, false, 33}));
    QVERIFY((shown[3] == std::tuple{99, true, false, 66}));
    QVERIFY((shown[4] == std::tuple{100, true, false, 99}));
    QTRY_VERIFY(progress_windows().isEmpty());
    QObject::disconnect(shown_connection);
    QVERIFY(!walletModel.wallet().quantumDescriptorMissing(OutputType::QUANTUM, pq::kSchemePrefixFalcon512));
    const QString falcon{TakeRequestedAddress(&shown_scheme)};
    QCOMPARE(shown_scheme, QString("Signature scheme: Falcon-512"));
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
    // The next address of that scheme comes at once: its keys exist.
    schemes->setCurrentIndex(schemes->findData(static_cast<int>(pq::kSchemePrefixFalcon512)));
    request->click();
    QVERIFY(request->isEnabled());
    const QString falcon_next{TakeRequestedAddress()};
    QVERIFY(falcon_next.startsWith("bcrt1z") && falcon_next != falcon);
    QVERIFY(owner(falcon_next) == falcon_owner);
    QVERIFY(WITH_LOCK(progress_mutex, return progress.empty()));
    // While keys are made for something else, a request that needs keys of its own does nothing.
    QVERIFY(walletModel.makeQuantumKeys(OutputType::QUANTUM, pq::kSchemePrefixFalcon1024));
    schemes->setCurrentIndex(schemes->findData(static_cast<int>(pq::kSchemePrefixMLDSA65)));
    const QString no_box{"no box"};
    QString box{no_box};
    ConfirmMessage(&box, 0ms);
    request->click();
    QVERIFY(request->isEnabled());
    QTRY_VERIFY(!walletModel.makingQuantumKeys());
    qApp->processEvents();
    QCOMPARE(box, no_box);
    QVERIFY(TakeRequestedAddress().isEmpty());
    QVERIFY(!walletModel.wallet().quantumDescriptorMissing(OutputType::QUANTUM, pq::kSchemePrefixFalcon1024));
    QVERIFY(walletModel.wallet().quantumDescriptorMissing(OutputType::QUANTUM, pq::kSchemePrefixMLDSA65));
    QTRY_COMPARE(WITH_LOCK(progress_mutex, return progress.size()), size_t{5});
    WITH_LOCK(progress_mutex, progress.clear());
    schemes->setCurrentIndex(0);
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
    const QString hybrid_address{TakeRequestedAddress(&shown_scheme)};
    QCOMPARE(shown_scheme, QString("Signature scheme: ML-DSA-65"));
    QVERIFY(hybrid_address.startsWith("bcrt1z"));
    QCOMPARE(owner(hybrid_address).second, uint8_t{pq::kSchemePrefixMLDSA65});
    schemes->setCurrentIndex(schemes->findData(static_cast<int>(pq::kSchemePrefixMLDSA87)));
    const int requests_before{walletModel.getRecentRequestsTableModel()->rowCount({})};
    request->click();
    QTRY_VERIFY(request->isEnabled());
    QCOMPARE(owner(TakeRequestedAddress()).second, uint8_t{pq::kSchemePrefixMLDSA87});
    // One request for one click, also the second time that keys had to be made
    QCOMPARE(walletModel.getRecentRequestsTableModel()->rowCount({}), requests_before + 1);
    QCOMPARE(WITH_LOCK(progress_mutex, return progress.size()), size_t{5});

    // Back to a usual type: the list is hidden and empty, and the address is of that type.
    types->setCurrentIndex(types->findData(static_cast<int>(OutputType::BECH32)));
    QVERIFY(schemes->isHidden());
    QCOMPARE(schemes->count(), 0);
    request->click();
    QVERIFY(TakeRequestedAddress(&shown_scheme).startsWith("bcrt1q"));
    QCOMPARE(shown_scheme, QString("not shown"));

    // What the wallet says when it gives no address reaches the dialog.
    AddressTableModel* addresses = walletModel.getAddressTableModel();
    QVERIFY(addresses->addRow(AddressTableModel::Receive, "", "", OutputType::BECH32, pq::kSchemePrefixMLDSA44).isEmpty());
    QCOMPARE(addresses->getEditStatus(), AddressTableModel::KEY_GENERATION_FAILURE);
    QCOMPARE(addresses->getLastError(), QString("A signature scheme is chosen for the post-quantum address types only"));
    QVERIFY(!addresses->addRow(AddressTableModel::Receive, "", "", OutputType::QUANTUM, pq::kSchemePrefixMLDSA65).isEmpty());
    QCOMPARE(addresses->getEditStatus(), AddressTableModel::OK);
    QVERIFY(addresses->getLastError().isEmpty());

    // The window of the wallet that shows the progress: a rescan can be stopped, the making of keys cannot.
    qApp->processEvents(); // the reports of the keys made just now are shown and gone
    const QString keys_title{"[default wallet] Generating post-quantum keys…"};
    const QString rescan_title{"[default wallet] Rescanning…"};
    for (const bool rescan : {false, true}) {
        const QString title{rescan ? rescan_title : keys_title};
        QVERIFY(progress_windows().isEmpty());
        view.showProgress(title, 0);
        view.showProgress(title, 40);
        QCOMPARE(progress_windows().size(), 1);
        QProgressDialog* window{progress_windows()[0]};
        QCOMPARE(window->labelText(), title);
        QCOMPARE(window->value(), 40);
        QCOMPARE(window->findChild<QPushButton*>() != nullptr, rescan);
        // Closed by the user (the Escape key does that without a button): a rescan is stopped,
        // the window of the keys is back with the next report.
        window->cancel();
        QVERIFY(progress_windows().isEmpty());
        view.showProgress(title, 60);
        QCOMPARE(wallet->IsAbortingRescan(), rescan);
        QCOMPARE(progress_windows().size(), rescan ? 0 : 1);
        view.showProgress(title, 100);
        qApp->processEvents();
        QVERIFY(progress_windows().isEmpty());
    }
    // Keys are made while a rescan is shown (both asked for by RPC): one window at a time, and none is left.
    view.showProgress(rescan_title, 0);
    view.showProgress(rescan_title, 20);
    view.showProgress(keys_title, 0);
    view.showProgress(keys_title, 50);
    QCOMPARE(progress_windows().size(), 1);
    QCOMPARE(progress_windows()[0]->labelText(), keys_title);
    QVERIFY(!progress_windows()[0]->findChild<QPushButton*>());
    view.showProgress(keys_title, 100);
    view.showProgress(rescan_title, 30);
    view.showProgress(rescan_title, 100);
    qApp->processEvents();
    QVERIFY(progress_windows().isEmpty());
}

//! Bells: the signature schemes of the wallet in the options dialog.
void TestQuantumOptions(interfaces::Node& node, TestChain100Setup& test)
{
    const std::shared_ptr<CWallet> wallet = SetupDescriptorsWallet(node, test);
    WITH_LOCK(wallet->cs_wallet, wallet->m_keypool_size = 3);
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    MiniGUI mini_gui(node, platformStyle.get());
    mini_gui.initModelForWallet(node, wallet, platformStyle.get());
    WalletModel& walletModel = *mini_gui.walletModel;
    const auto schemes{[&](OutputType type) {
        LOCK(wallet->cs_wallet);
        return std::pair{wallet->GetActiveQuantumScheme(type, /*internal=*/false), wallet->GetActiveQuantumScheme(type, /*internal=*/true)};
    }};
    const auto both{[](uint8_t prefix) { return std::pair{std::optional<uint8_t>{prefix}, std::optional<uint8_t>{prefix}}; }};
    const auto descriptors{[&] { return WITH_LOCK(wallet->cs_wallet, return wallet->GetAllScriptPubKeyMans().size()); }};
    QVERIFY(schemes(OutputType::QUANTUM) == both(pq::kSchemePrefixMLDSA44));
    QVERIFY(schemes(OutputType::QUANTUM_HYBRID) == both(pq::kSchemePrefixMLDSA44));
    const size_t first_count{descriptors()};

    // What the wallet reports while keys are made, and on which thread; what the model says at the end
    std::vector<std::pair<int, bool>> progress;
    Mutex progress_mutex;
    const QThread* const gui_thread{QThread::currentThread()};
    const btcsignals::scoped_connection progress_connection{wallet->ShowProgress.connect([&](const std::string& title, int percent) {
        LOCK(progress_mutex);
        if (title == "[default wallet] Generating post-quantum keys…") progress.emplace_back(percent, QThread::currentThread() == gui_thread);
    })};
    QStringList results;
    QStringList messages;
    QObject::connect(&walletModel, &WalletModel::quantumSchemesSet, [&](const QString& error) { results.push_back(error); });
    QObject::connect(&walletModel, &WalletModel::message, [&](const QString& title, const QString& text, unsigned int style) {
        messages.push_back(QString("%1|%2|%3").arg(title, text).arg(style == CClientUIInterface::MSG_ERROR ? "error" : "other"));
    });
    // The list of the receive dialog names the scheme of the wallet
    ReceiveCoinsDialog receive(platformStyle.get());
    receive.setModel(&walletModel);
    QComboBox* receive_types = receive.findChild<QComboBox*>("addressType");
    receive_types->setCurrentIndex(receive_types->findData(static_cast<int>(OutputType::QUANTUM)));
    QCOMPARE(receive.findChild<QComboBox*>("schemeCombo")->itemText(0), QString("Wallet default (ML-DSA-44)"));

    //! The dialog as the main window opens it. Chooses the schemes (0: leave), clicks OK; says whether the dialog was closed by that.
    const QString no_box{"no box"};
    QString box;
    const auto set_in_options{[&](uint8_t quantum, uint8_t hybrid, bool& closed, bool with_wallet = true) {
        OptionsDialog options(nullptr, /*enableWallet=*/true);
        options.setClientModel(mini_gui.clientModel.get());
        options.setModel(&mini_gui.optionsModel);
        QGroupBox* group = options.findChild<QGroupBox*>("groupBoxQuantumSchemes");
        QComboBox* quantum_list = options.findChild<QComboBox*>("quantumScheme");
        QComboBox* hybrid_list = options.findChild<QComboBox*>("quantumHybridScheme");
        // Without a wallet there is nothing to set
        QVERIFY(!group->isEnabled());
        QCOMPARE(quantum_list->count(), 0);
        if (with_wallet) {
            options.setWalletModel(&walletModel);
            QVERIFY(group->isEnabled());
            // The five schemes, and the one of the wallet is shown
            for (QComboBox* list : {quantum_list, hybrid_list}) {
                QVERIFY(list->isEnabled());
                QCOMPARE(list->count(), 5);
                for (int i = 0; i < 5; ++i) QCOMPARE(list->itemData(i).toInt(), 7 + i);
            }
            QCOMPARE(quantum_list->itemText(0), QString("Falcon-512"));
            QCOMPARE(quantum_list->currentData().toInt(), int{*schemes(OutputType::QUANTUM).first});
            QCOMPARE(hybrid_list->currentData().toInt(), int{*schemes(OutputType::QUANTUM_HYBRID).first});
            if (quantum) quantum_list->setCurrentIndex(quantum_list->findData(int{quantum}));
            if (hybrid) hybrid_list->setCurrentIndex(hybrid_list->findData(int{hybrid}));
        }
        options.show();
        box = no_box;
        ConfirmMessage(&box, 0ms);
        options.findChild<QPushButton*>("okButton")->click();
        closed = options.isHidden();
    }};
    bool closed{false};

    // OK with nothing changed, and without a wallet: nothing starts
    set_in_options(0, 0, closed);
    QVERIFY(closed);
    set_in_options(pq::kSchemePrefixMLDSA44, pq::kSchemePrefixMLDSA44, closed);
    QVERIFY(closed);
    set_in_options(0, 0, closed, /*with_wallet=*/false);
    QVERIFY(closed);
    QVERIFY(!walletModel.makingQuantumKeys());
    qApp->processEvents();
    QVERIFY(results.isEmpty());
    QCOMPARE(box, no_box);

    // Another scheme for one address type: the dialog closes, the keys of both sides are made on
    // another thread with one report, then the scheme is set.
    set_in_options(pq::kSchemePrefixFalcon512, 0, closed);
    QVERIFY(closed);
    QVERIFY(walletModel.makingQuantumKeys());
    QTRY_COMPARE(results.size(), 1);
    QCOMPARE(results[0], QString());
    QVERIFY(!walletModel.makingQuantumKeys());
    QVERIFY(schemes(OutputType::QUANTUM) == both(pq::kSchemePrefixFalcon512));
    QVERIFY(schemes(OutputType::QUANTUM_HYBRID) == both(pq::kSchemePrefixMLDSA44));
    QCOMPARE(descriptors(), first_count + 2);
    {
        LOCK(progress_mutex);
        QVERIFY((progress == std::vector<std::pair<int, bool>>{{0, false}, {16, false}, {33, false}, {50, false}, {66, false}, {83, false}, {99, false}, {100, false}}));
        progress.clear();
    }
    QCOMPARE(box, no_box);
    QVERIFY(messages.isEmpty());
    // The receive dialog follows
    QCOMPARE(receive.findChild<QComboBox*>("schemeCombo")->itemText(0), QString("Wallet default (Falcon-512)"));

    // Both address types at once; the scheme from before has its descriptors, so only the hybrid keys are made
    set_in_options(pq::kSchemePrefixMLDSA44, pq::kSchemePrefixMLDSA87, closed);
    QVERIFY(closed);
    QTRY_COMPARE(results.size(), 2);
    QCOMPARE(results[1], QString());
    QVERIFY(schemes(OutputType::QUANTUM) == both(pq::kSchemePrefixMLDSA44));
    QVERIFY(schemes(OutputType::QUANTUM_HYBRID) == both(pq::kSchemePrefixMLDSA87));
    QCOMPARE(descriptors(), first_count + 4);
    QCOMPARE(WITH_LOCK(progress_mutex, return progress.size()), size_t{8});
    QCOMPARE(receive.findChild<QComboBox*>("schemeCombo")->itemText(0), QString("Wallet default (ML-DSA-44)"));

    // While the wallet makes keys for something else, the dialog says so and stays open
    QVERIFY(walletModel.makeQuantumKeys(OutputType::QUANTUM, pq::kSchemePrefixFalcon1024));
    set_in_options(pq::kSchemePrefixFalcon512, 0, closed);
    QVERIFY(!closed);
    QCOMPARE(box, QString("The wallet is making keys. Try again when it is done."));
    QTRY_VERIFY(!walletModel.makingQuantumKeys());
    QVERIFY(schemes(OutputType::QUANTUM) == both(pq::kSchemePrefixMLDSA44));
    QCOMPARE(results.size(), 2);

    // What the wallet refuses is told by the model, since the dialog is closed by then
    const size_t count_before_refusal{descriptors()};
    QVERIFY(walletModel.setQuantumSchemes({{OutputType::QUANTUM_HYBRID, pq::kSchemePrefixFalcon512}, {OutputType::BECH32, pq::kSchemePrefixFalcon512}, {OutputType::QUANTUM, pq::kSchemePrefixFalcon512}}));
    QVERIFY(!walletModel.setQuantumSchemes({{OutputType::QUANTUM, pq::kSchemePrefixFalcon512}})); // one at a time
    QTRY_COMPARE(results.size(), 3);
    QCOMPARE(results[2], QString("A signature scheme is chosen for the post-quantum address types only"));
    QCOMPARE(messages, QStringList{"Signature scheme|A signature scheme is chosen for the post-quantum address types only|error"});
    // All or none: one was refused, so the one before it is not set either
    QVERIFY(schemes(OutputType::QUANTUM_HYBRID) == both(pq::kSchemePrefixMLDSA87));
    QVERIFY(schemes(OutputType::QUANTUM) == both(pq::kSchemePrefixMLDSA44));
    // and no keys were made for it
    QCOMPARE(descriptors(), count_before_refusal);
}

//! Bells: a wallet whose keys are being made is closed: the keys are finished first, and a wallet that was unlocked for them is locked again.
void TestQuantumKeysAtClose(interfaces::Node& node, TestChain100Setup& test)
{
    const std::shared_ptr<CWallet> wallet = SetupDescriptorsWallet(node, test);
    QVERIFY(wallet->EncryptWallet("passphrase"));
    WITH_LOCK(wallet->cs_wallet, wallet->m_keypool_size = 3);
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    {
        MiniGUI mini_gui(node, platformStyle.get());
        mini_gui.initModelForWallet(node, wallet, platformStyle.get());
        WalletModel& walletModel = *mini_gui.walletModel;
        // Not unlocked: nothing is started
        QVERIFY(!walletModel.makeQuantumKeys(OutputType::QUANTUM, pq::kSchemePrefixFalcon1024));
        QVERIFY(!walletModel.makingQuantumKeys());
        QObject::connect(&walletModel, &WalletModel::requireUnlock, [&] { QVERIFY(wallet->Unlock("passphrase")); });
        QVERIFY(walletModel.makeQuantumKeys(OutputType::QUANTUM, pq::kSchemePrefixFalcon1024));
        QVERIFY(walletModel.makingQuantumKeys());
        QVERIFY(!wallet->IsLocked());
    }
    QVERIFY(wallet->IsLocked());
    LOCK(wallet->cs_wallet);
    QVERIFY(wallet->IsQuantumActive());
    QVERIFY(!wallet->QuantumDescriptorMissing(OutputType::QUANTUM, pq::kSchemePrefixFalcon1024));
    QVERIFY(wallet->QuantumDescriptorMissing(OutputType::QUANTUM, pq::kSchemePrefixFalcon512));
}

//! Open a wallet that missed blocks and restore its backup with the filter index enabled.
void TestLoadWalletProgress(interfaces::Node& node, TestChain100Setup& test)
{
    const std::string name{"catch-up"};
    const auto backup = test.m_path_root / "catch-up.dat";
    {
        std::vector<bilingual_str> warnings;
        auto wallet = node.walletLoader().createWallet(name, {}, WALLET_FLAG_DESCRIPTORS, warnings);
        QVERIFY(wallet);
        QVERIFY((*wallet)->backupWallet(fs::PathToString(backup)));
        (*wallet)->remove();
    }
    // Cross a multiple of 100, where the scanner reports an intermediate percentage.
    test.mineBlocks(110);

    std::unique_ptr<const PlatformStyle> style{PlatformStyle::instantiate("other")};
    MiniGUI gui(node, style.get());
    WalletController controller(*gui.clientModel, style.get(), nullptr);
    enum class Load { OPEN, CURRENT, SHORT, MISSING, RESTORE };
    for (const auto load : {Load::OPEN, Load::CURRENT, Load::SHORT, Load::MISSING, Load::RESTORE}) {
        if (load == Load::SHORT) test.mineBlocks(1);
        std::unique_ptr<interfaces::Handler> cleanup;
        if (load == Load::RESTORE) {
            QVERIFY(InitBlockFilterIndex([&] { return interfaces::MakeChain(test.m_node); }, BlockFilterType::BASIC, 1_MiB, /*f_memory=*/true));
            cleanup = interfaces::MakeCleanupHandler([] { DestroyBlockFilterIndex(BlockFilterType::BASIC); });
            auto* index = GetBlockFilterIndex(BlockFilterType::BASIC);
            QVERIFY(index->Init());
            index->Sync();
            QVERIFY(index->BlockUntilSyncedToCurrentChain());
        }
        QWidget parent;
        std::vector<int> reports;
        QObject::connect(&controller, &WalletController::walletLoadProgress, &parent, [&](const QString& wallet, const QString&, int percent) {
            if (wallet != "other") reports.push_back(percent);
        }, Qt::QueuedConnection);
        QPointer<WalletModel> model;
        WalletControllerActivity* activity;
        if (load == Load::RESTORE) {
            auto* restore = new RestoreWalletActivity(&controller, &parent);
            activity = restore;
            QObject::connect(restore, &RestoreWalletActivity::restored, &parent, [&](WalletModel* wallet) { model = wallet; });
            restore->restore(backup, "restored");
        } else {
            auto* open = new OpenWalletActivity(&controller, &parent);
            activity = open;
            QObject::connect(open, &OpenWalletActivity::opened, &parent, [&](WalletModel* wallet) { model = wallet; });
            open->open(load == Load::MISSING ? "missing" : name);
        }
        QPointer<QProgressDialog> dialog = parent.findChild<QProgressDialog*>();
        QVERIFY(dialog);
        QCOMPARE(dialog->maximum(), 0);
        const QString original = dialog->labelText();
        bool saw_progress{false}, finished{false};
        QObject::connect(dialog->findChild<QProgressBar*>(), &QProgressBar::valueChanged, &parent, [&](int value) {
            if (value <= 0) return;
            QCOMPARE(dialog->maximum(), 100);
            QVERIFY(value < 100);
            QVERIFY(dialog->labelText().contains(load == Load::RESTORE ? "[restored] Rescanning…" : "[catch-up] Rescanning…"));
            saw_progress = true;
        });
        QObject::connect(activity, &WalletControllerActivity::finished, &parent, [&] {
            finished = true;
            QCOMPARE(dialog->maximum(), 0);
            QCOMPARE(dialog->labelText(), original);
        });
        // Progress for a different wallet must not change this dialog.
        Q_EMIT controller.walletLoadProgress("other", "unrelated", 42);
        QTimer dismiss;
        bool error{false};
        QObject::connect(&dismiss, &QTimer::timeout, [&] {
            if (auto* box = parent.findChild<QMessageBox*>()) {
                error = box->icon() == QMessageBox::Critical;
                box->accept();
                if (load == Load::RESTORE) QVERIFY(dialog && dialog->isVisible());
            }
        });
        dismiss.start(10);
        QTRY_VERIFY_WITH_TIMEOUT(finished, 30000);
        QTRY_VERIFY(!dialog);
        QCOMPARE(error, load == Load::MISSING);
        if (load == Load::SHORT) QCOMPARE(reports, (std::vector<int>{0, 100}));
        if (load == Load::CURRENT || load == Load::MISSING) QVERIFY(reports.empty());
        QCOMPARE(saw_progress, load == Load::OPEN || load == Load::RESTORE);
        QCOMPARE(bool(model), load != Load::MISSING);
        if (model) {
            model->wallet().remove();
            QTRY_VERIFY(!model);
        }
    }
}

//! Bells: a wallet that another thread loads is given to the GUI without a wait for the GUI thread.
//! That thread has the list of wallets locked then, and the GUI thread may be waiting for the list.
void TestLoadWalletWithoutGuiThread(interfaces::Node& node)
{
    const std::string name{"other-thread"};
    std::unique_ptr<const PlatformStyle> style{PlatformStyle::instantiate("other")};
    MiniGUI gui(node, style.get());
    QPointer<WalletModel> model;
    {
        WalletController controller(*gui.clientModel, style.get(), nullptr);
        QObject::connect(&controller, &WalletController::walletAdded, &controller, [&](WalletModel* added) { model = added; });
        auto load = std::async(std::launch::async, [&] {
            std::vector<bilingual_str> warnings;
            return bool(node.walletLoader().createWallet(name, {}, WALLET_FLAG_DESCRIPTORS | wallet::WALLET_FLAG_BLANK_WALLET, warnings));
        });
        // No Qt event is processed during this wait.
        const bool loaded{load.wait_for(std::chrono::seconds{20}) == std::future_status::ready};
        while (load.wait_for(std::chrono::milliseconds{10}) != std::future_status::ready) QCoreApplication::processEvents();
        QVERIFY(loaded);
        QVERIFY(load.get());
        QTRY_VERIFY(model);
    }
    // The controller deletes the models that it still has.
    QVERIFY(!model);
    for (auto& wallet : node.walletLoader().getWallets()) {
        if (wallet->getWalletName() == name) wallet->remove();
    }
}

//! Bells: Close All Wallets does not keep the controller locked while it closes a wallet. A thread
//! that gives a wallet to the GUI has the list of wallets locked and waits for the controller, and
//! closing a wallet waits for that list.
void TestCloseAllWalletsDuringLoad(interfaces::Node& node)
{
    const auto flags{WALLET_FLAG_DESCRIPTORS | wallet::WALLET_FLAG_BLANK_WALLET};
    std::unique_ptr<const PlatformStyle> style{PlatformStyle::instantiate("other")};
    MiniGUI gui(node, style.get());
    WalletController controller(*gui.clientModel, style.get(), nullptr);
    int models{0};
    QObject::connect(&controller, &WalletController::walletAdded, &controller, [&] { ++models; });
    QObject::connect(&controller, &WalletController::walletRemoved, &controller, [&] { --models; });
    std::vector<bilingual_str> warnings;
    auto open{node.walletLoader().createWallet("open", {}, flags, warnings)};
    QVERIFY(open);
    QTRY_COMPARE(models, 1);

    // Called by the GUI thread while it closes the wallet, with the list of wallets released: another
    // thread gives a wallet to the GUI, which needs the controller.
    std::future<bool> load;
    bool loaded{false};
    const auto unload = (*open)->handleUnload([&] {
        load = std::async(std::launch::async, [&] {
            std::vector<bilingual_str> ignored;
            return bool(node.walletLoader().createWallet("loading", {}, flags, ignored));
        });
        loaded = load.wait_for(std::chrono::seconds{20}) == std::future_status::ready;
    });
    ConfirmMessage(nullptr, 0ms);
    QWidget parent;
    controller.closeAllWallets(&parent);
    QVERIFY(load.valid());
    QVERIFY(load.get());
    QVERIFY(loaded);

    // The wallet that was open is closed, and the one that was given meanwhile is open.
    auto wallets{node.walletLoader().getWallets()};
    QCOMPARE(wallets.size(), size_t{1});
    QCOMPARE(wallets[0]->getWalletName(), std::string{"loading"});
    QTRY_COMPARE(models, 1);
    wallets[0]->remove();
    QTRY_COMPARE(models, 0);
}

//! Bells: what the GUI shows while a wallet is created. For one that makes keys: what the wallet
//! reports, which the main window shows with a bar. For one that makes none: a window without an end.
void TestCreateWalletProgress(interfaces::Node& node)
{
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    MiniGUI mini_gui(node, platformStyle.get());
    WalletController controller(*mini_gui.clientModel, platformStyle.get(), nullptr);
    const auto endless_windows{[] {
        int count{0};
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (auto* window{qobject_cast<QProgressDialog*>(widget)}; window && !window->isHidden() && window->maximum() == 0) ++count;
        }
        return count;
    }};
    std::vector<std::pair<QString, int>> reports;
    int endless_at_a_report{0};
    QObject::connect(mini_gui.clientModel.get(), &ClientModel::showProgress, &controller, [&](const QString& title, int percent) {
        reports.emplace_back(title, percent);
        endless_at_a_report += endless_windows();
    });
    for (const bool blank : {false, true}) {
        const QString name{blank ? "created blank" : "created with keys"};
        reports.clear();
        auto* activity{new CreateWalletActivity(&controller, nullptr)};
        WalletModel* created{nullptr};
        bool finished{false};
        QObject::connect(activity, &CreateWalletActivity::created, [&](WalletModel* model) { created = model; });
        QObject::connect(activity, &CreateWalletActivity::finished, [&] { finished = true; });
        QObject::connect(activity, &CreateWalletActivity::finished, activity, &QObject::deleteLater);
        activity->create();
        CreateWalletDialog* dialog{nullptr};
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (auto* found{qobject_cast<CreateWalletDialog*>(widget)}; found && !found->isHidden()) dialog = found;
        }
        QVERIFY(dialog);
        dialog->findChild<QLineEdit*>("wallet_name_line_edit")->setText(name);
        dialog->findChild<QCheckBox*>("blank_wallet_checkbox")->setChecked(blank);
        dialog->accept();
        if (blank) {
            QTRY_COMPARE(endless_windows(), 1);
        } else {
            qApp->processEvents();
            QCOMPARE(endless_windows(), 0);
        }
        QTRY_VERIFY_WITH_TIMEOUT(finished, 60000);
        QVERIFY(created);
        QTRY_COMPARE(endless_windows(), 0);
        if (blank) {
            QVERIFY(reports.empty());
        } else {
            const QString title{"[created with keys] Creating wallet…"};
            QVERIFY(reports.size() >= 3 && reports.size() <= 101);
            for (size_t i{0}; i < reports.size(); ++i) {
                QCOMPARE(reports[i].first, title);
                if (i == 0) {
                    QCOMPARE(reports[i].second, 0);
                } else if (i + 1 == reports.size()) {
                    QCOMPARE(reports[i].second, 100);
                } else {
                    QVERIFY(reports[i].second > reports[i - 1].second && reports[i].second <= 99);
                }
            }
            QCOMPARE(endless_at_a_report, 0);
            // The wallet has its post-quantum keys
            QVERIFY(created->wallet().getQuantumScheme(OutputType::QUANTUM).has_value());
        }
        created->wallet().remove();
        QTest::qWait(100);
    }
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

    // The receive page of the wallet view exists before the wallet is unlocked for the first time.
    // Its default type is one that the unlock adds: the selection has to stay as it is then.
    const OutputType default_type{wallet->m_default_address_type};
    wallet->m_default_address_type = OutputType::QUANTUM;
    ReceiveCoinsDialog open_page(platformStyle.get());
    open_page.setModel(&walletModel);
    auto* open_types = open_page.findChild<QComboBox*>("addressType");
    QCOMPARE(open_types->count(), 4);
    const auto open_type = open_types->currentData();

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
                                "Bells Core 3.x cannot open the wallet any more; a copy of the wallet file as it was before is at \""), qPrintable(message));
    QVERIFY(message.endsWith(".pre-quantum.bak\"."));
    QCOMPARE(walletModel.getEncryptionStatus(), WalletModel::Unlocked);
    QCOMPARE(WITH_LOCK(wallet->cs_wallet, return wallet->GetActiveQuantumTypes().size()), size_t{4});
    QCOMPARE(open_types->count(), 6);
    QCOMPARE(open_types->currentData(), open_type);
    wallet->m_default_address_type = default_type;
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

    // A locked wallet and a scheme that it has no keys of: the passphrase is asked for first, and
    // the wallet is unlocked for as long as the keys are made.
    wallet->Lock();
    WITH_LOCK(wallet->cs_wallet, wallet->m_keypool_size = 3);
    ReceiveCoinsDialog dialog(platformStyle.get());
    dialog.setModel(&walletModel);
    QComboBox* types = dialog.findChild<QComboBox*>("addressType");
    QComboBox* schemes = dialog.findChild<QComboBox*>("schemeCombo");
    QPushButton* request = dialog.findChild<QPushButton*>("receiveButton");
    const size_t count_before{WITH_LOCK(wallet->cs_wallet, return wallet->GetAllScriptPubKeyMans().size())};
    const auto choose_falcon{[&] {
        types->setCurrentIndex(types->findData(static_cast<int>(OutputType::QUANTUM)));
        schemes->setCurrentIndex(schemes->findData(static_cast<int>(pq::kSchemePrefixFalcon512)));
    }};
    // Not unlocked (nothing answers the request for the passphrase here): no keys, and the dialog says so
    choose_falcon();
    message = no_box;
    ConfirmMessage(&message, 0ms);
    request->click();
    QApplication::processEvents();
    QCOMPARE(message, QString("Could not unlock wallet."));
    QVERIFY(request->isEnabled());
    QVERIFY(TakeRequestedAddress().isEmpty());
    QCOMPARE(WITH_LOCK(wallet->cs_wallet, return wallet->GetAllScriptPubKeyMans().size()), count_before);
    // Unlocked on request
    int asked{0};
    const QMetaObject::Connection answer{QObject::connect(&walletModel, &WalletModel::requireUnlock, [&] {
        ++asked;
        QVERIFY(wallet->Unlock("passphrase"));
    })};
    choose_falcon();
    request->click();
    QCOMPARE(asked, 1);
    QVERIFY(!request->isEnabled());
    QCOMPARE(walletModel.getEncryptionStatus(), WalletModel::Unlocked);
    QTRY_VERIFY(request->isEnabled());
    const QString falcon{TakeRequestedAddress()};
    QVERIFY(falcon.startsWith("bcrt1z"));
    QCOMPARE(WITH_LOCK(wallet->cs_wallet, return wallet->GetAllScriptPubKeyMans().size()), count_before + 1);
    QCOMPARE(walletModel.getEncryptionStatus(), WalletModel::Locked);
    // Its keys exist now: the next address needs no passphrase
    choose_falcon();
    request->click();
    QVERIFY(TakeRequestedAddress().startsWith("bcrt1z"));
    QCOMPARE(asked, 1);
    QObject::disconnect(answer);

    // The options dialog and the locked wallet: the keys of a scheme cannot be made without the
    // passphrase. Not given: the dialog says so, stays open, and nothing is set.
    const auto scheme_of{[&](bool internal) { return WITH_LOCK(wallet->cs_wallet, return wallet->GetActiveQuantumScheme(OutputType::QUANTUM, internal)); }};
    QStringList results;
    QObject::connect(&walletModel, &WalletModel::quantumSchemesSet, [&](const QString& error) { results.push_back(error); });
    const auto set_in_options{[&](uint8_t scheme, bool& closed) {
        OptionsDialog options(nullptr, /*enableWallet=*/true);
        options.setClientModel(mini_gui.clientModel.get());
        options.setModel(&mini_gui.optionsModel);
        options.setWalletModel(&walletModel);
        QComboBox* list = options.findChild<QComboBox*>("quantumScheme");
        list->setCurrentIndex(list->findData(int{scheme}));
        options.show();
        message = no_box;
        ConfirmMessage(&message, 0ms);
        options.findChild<QPushButton*>("okButton")->click();
        closed = options.isHidden();
    }};
    bool closed{true};
    QCOMPARE(walletModel.getEncryptionStatus(), WalletModel::Locked);
    // Falcon-512 has its receiving descriptor from above, and none for change
    for (const uint8_t scheme : {pq::kSchemePrefixFalcon512, pq::kSchemePrefixMLDSA87}) {
        set_in_options(scheme, closed);
        QVERIFY(!closed);
        QCOMPARE(message, QString("Could not unlock wallet."));
        QVERIFY(!walletModel.makingQuantumKeys());
        QVERIFY(scheme_of(false) == std::optional<uint8_t>{pq::kSchemePrefixMLDSA44});
        QVERIFY(scheme_of(true) == std::optional<uint8_t>{pq::kSchemePrefixMLDSA44});
    }
    QVERIFY(results.isEmpty());
    // Given: the keys are made, the scheme is set, and the wallet is locked again
    asked = 0;
    const QMetaObject::Connection second_answer{QObject::connect(&walletModel, &WalletModel::requireUnlock, [&] {
        ++asked;
        QVERIFY(wallet->Unlock("passphrase"));
    })};
    set_in_options(pq::kSchemePrefixFalcon512, closed);
    QVERIFY(closed);
    QCOMPARE(message, no_box);
    QCOMPARE(asked, 1);
    QCOMPARE(walletModel.getEncryptionStatus(), WalletModel::Unlocked);
    QTRY_COMPARE(results.size(), 1);
    QCOMPARE(results[0], QString());
    QCOMPARE(walletModel.getEncryptionStatus(), WalletModel::Locked);
    QVERIFY(scheme_of(false) == std::optional<uint8_t>{pq::kSchemePrefixFalcon512});
    QVERIFY(scheme_of(true) == std::optional<uint8_t>{pq::kSchemePrefixFalcon512});
    // Back to a scheme that has its descriptors: no passphrase is asked for
    set_in_options(pq::kSchemePrefixMLDSA44, closed);
    QVERIFY(closed);
    QCOMPARE(asked, 1);
    QTRY_COMPARE(results.size(), 2);
    QCOMPARE(results[1], QString());
    QVERIFY(scheme_of(false) == std::optional<uint8_t>{pq::kSchemePrefixMLDSA44});
    QCOMPARE(walletModel.getEncryptionStatus(), WalletModel::Locked);
    QObject::disconnect(second_answer);
}

//! Bells: a wallet file that has a post-quantum public key which is not the key of its seed. The dialog
//! that unlocks the wallet and the dialog that changes its passphrase say so; the wallet stays locked.
void TestQuantumWrongKey(interfaces::Node& node, TestChain100Setup& test)
{
    const std::shared_ptr<CWallet> made = SetupDescriptorsWallet(node, test);
    QVERIFY(made->EncryptWallet("passphrase"));
    // A copy of its file with the first change key in the place of the first receiving key
    auto database{wallet::DuplicateMockDatabase(made->GetDatabase())};
    {
        LOCK(made->cs_wallet);
        auto* receive{dynamic_cast<DescriptorScriptPubKeyMan*>(made->GetScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/false))};
        auto* change{dynamic_cast<DescriptorScriptPubKeyMan*>(made->GetScriptPubKeyMan(OutputType::QUANTUM, /*internal=*/true))};
        QVERIFY(receive && change);
        LOCK2(receive->cs_desc_man, change->cs_desc_man);
        const auto receive_keys{receive->GetWalletDescriptor().cache.GetCachedDerivedQuantumPubKeys()};
        const auto change_keys{change->GetWalletDescriptor().cache.GetCachedDerivedQuantumPubKeys()};
        QCOMPARE(receive_keys.size(), size_t{1});
        QCOMPARE(change_keys.size(), size_t{1});
        QVERIFY(wallet::WalletBatch(*database).WriteDescriptorQuantumPubKeyCache(change_keys.begin()->second.at(0), receive->GetID(), receive_keys.begin()->first, 0));
    }
    bilingual_str load_error;
    std::vector<bilingual_str> load_warnings;
    std::shared_ptr<CWallet> wallet{CWallet::LoadExisting(*Assert(node.context()->wallet_loader->context()), "", std::move(database), load_error, load_warnings)};
    QVERIFY2(wallet, load_error.original.c_str());
    {
        std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
        MiniGUI mini_gui(node, platformStyle.get());
        mini_gui.initModelForWallet(node, wallet, platformStyle.get());
        WalletModel& walletModel = *mini_gui.walletModel;
        QCOMPARE(walletModel.getEncryptionStatus(), WalletModel::Locked);

        const QString no_box{"no message box"};
        const QString wrong_key{"Error unlocking wallet: post-quantum keys kept in the wallet file are not the keys of its seed. Your wallet file may be corrupt."};
        // Fills in a dialog and confirms it. message: the text of the message box that it showed, if any.
        const auto confirm{[&](AskPassphraseDialog::Mode mode, const QString& passphrase, QString& message) {
            message = no_box;
            AskPassphraseDialog dialog(mode, nullptr);
            dialog.setModel(&walletModel);
            dialog.findChild<QLineEdit*>("passEdit1")->setText(passphrase);
            if (mode == AskPassphraseDialog::ChangePass) {
                dialog.findChild<QLineEdit*>("passEdit2")->setText("a new passphrase");
                dialog.findChild<QLineEdit*>("passEdit3")->setText("a new passphrase");
            }
            ConfirmMessage(&message, 0ms);
            dialog.accept();
            QApplication::processEvents(); // without a message box the timer is still to run
            return dialog.result();
        }};

        QString message;
        for (int i{0}; i < 2; ++i) {
            QCOMPARE(confirm(AskPassphraseDialog::Unlock, "passphrase", message), int{QDialog::Rejected});
            QCOMPARE(message, wrong_key);
            QCOMPARE(walletModel.getEncryptionStatus(), WalletModel::Locked);
        }
        QCOMPARE(confirm(AskPassphraseDialog::Unlock, "another passphrase", message), int{QDialog::Rejected});
        QCOMPARE(message, QString("Error: The wallet passphrase entered was incorrect."));
        // The change of the passphrase unlocks the wallet first: the same answer, and the passphrase is as it was
        QCOMPARE(confirm(AskPassphraseDialog::ChangePass, "passphrase", message), int{QDialog::Rejected});
        QCOMPARE(message, wrong_key);
        QCOMPARE(walletModel.getEncryptionStatus(), WalletModel::Locked);
        QCOMPARE(confirm(AskPassphraseDialog::Unlock, "a new passphrase", message), int{QDialog::Rejected});
        QCOMPARE(message, QString("Error: The wallet passphrase entered was incorrect."));
        // The receive dialog gives no address of the descriptor that has the wrong key
        QVERIFY(!wallet->GetNewDestination(OutputType::QUANTUM, ""));
        QVERIFY(wallet->GetNewDestination(OutputType::BECH32, ""));
    }
    wallet::TestUnloadWallet(std::move(wallet));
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
    TestQuantumCoinControl(node, test);

    // Bells: post-quantum keys for an encrypted wallet from before them
    TestQuantumUnlock(node, test);

    // Bells: the signature schemes of the wallet in the options dialog
    TestQuantumOptions(node, test);

    // Bells: keys of another scheme are being made when the wallet is closed
    TestQuantumKeysAtClose(node, test);

    // Bells: a wallet file with a post-quantum public key that is not the key of its seed
    TestQuantumWrongKey(node, test);

    // Bells: the progress of a wallet that is created
    TestCreateWalletProgress(node);
    TestLoadWalletProgress(node, test);
    TestLoadWalletWithoutGuiThread(node);
    TestCloseAllWalletsDuringLoad(node);
}

} // namespace

void WalletTests::walletTests()
{
    TestGUI(m_node);
}
