// Copyright (c) 2026 The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bitcoin-build-config.h> // IWYU pragma: keep

#include <qt/test/translationtests.h>

#include <qt/guiutil.h>
#include <qt/modaloverlay.h>
#include <qt/platformstyle.h>
#ifdef ENABLE_WALLET
#include <qt/sendcoinsentry.h>
#include <qt/signverifymessagedialog.h>
#endif // ENABLE_WALLET

#include <QApplication>
#include <QByteArray>
#include <QCoreApplication>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeySequence>
#include <QPushButton>
#include <QRegularExpression>
#include <QString>
#include <QStringList>
#include <QToolButton>
#include <QTranslator>

#include <memory>

namespace {
/** A null pointer for a message without a disambiguation, as tr() passes it. */
const char* Disambiguation(const QByteArray& comment)
{
    return comment.isEmpty() ? nullptr : comment.constData();
}
} // namespace

// The data is written by contrib/translations/runtime-data.py from the
// catalogs in src/qt/locale and from contrib/translations/languages.json,
// which has, for each language, numbers that Qt uses each plural form for.
// The catalogs are checked without Qt by contrib/translations/validate.py;
// this test is the proof that the program shows what that check expects.
void TranslationTests::catalogs()
{
    Q_INIT_RESOURCE(bells_locale);

    QFile file(":/translation_test_data.json");
    QVERIFY(file.open(QIODevice::ReadOnly));
    // Not with braces: these classes have a constructor from a list, which would wrap the value.
    const QJsonArray languages = QJsonDocument::fromJson(file.readAll()).object().value("languages").toArray();
    QVERIFY(!languages.isEmpty());

    // Every catalog of the program is in the data, and the other way round.
    QStringList shipped{QDir(":/translations").entryList()};
    QStringList expected;
    for (const auto& item : languages) expected << item.toObject().value("language").toString();
    shipped.sort();
    expected.sort();
    QCOMPARE(shipped, expected);

    // A percent sign that Qt does not read (Arabic, fullwidth, small), or one with a space after it.
    const QRegularExpression not_an_argument{QStringLiteral("[\\x{066a}\\x{ff05}\\x{fe6a}]\\s*L?n|%\\s+L?n\\b")};
    QVERIFY(not_an_argument.isValid());

    int checked{0};
    for (const auto& item : languages) {
        const QJsonObject data = item.toObject();
        const QString language{data.value("language").toString()};
        const QByteArray name{language.toUtf8()};
        const QJsonArray examples = data.value("examples").toArray();
        // An English text that is not in the program is shown as it is in the code: "%n block(s)".
        if (language == "en") QVERIFY2(data.value("drafts").toArray().isEmpty(), "a draft in the English catalog");

        // As in initTranslations() of the program.
        QTranslator translator;
        QVERIFY2(translator.load(language, ":/translations/"), name.constData());
        QVERIFY(QCoreApplication::installTranslator(&translator));

        for (const auto& row : data.value("numerus").toArray()) {
            const QJsonArray message = row.toArray();
            const QByteArray context{message.at(0).toString().toUtf8()};
            const QByteArray source{message.at(1).toString().toUtf8()};
            const QByteArray comment{message.at(2).toString().toUtf8()};
            const QJsonArray forms = message.at(3).toArray();
            const QByteArray where{name + ": " + context + ": " + source};
            QVERIFY2(forms.size() == examples.size(), where.constData());
            for (int index = 0; index < examples.size(); ++index) {
                const QJsonArray numbers = examples.at(index).toArray();
                for (const auto& number : numbers) {
                    const int n{number.toInt()};
                    const QString shown{QCoreApplication::translate(context.constData(), source.constData(), Disambiguation(comment), n)};
                    // As Qt does it: %Ln is the number as the locale writes it.
                    const QString localized{QStringLiteral("%L1").arg(n)};
                    QString form{forms.at(index).toString()};
                    form.replace("%Ln", localized);
                    form.replace("%n", QString::number(n));
                    const QByteArray detail{where + " for " + QByteArray::number(n) + ": " + shown.toUtf8()};
                    QVERIFY2(shown == form, detail.constData());
                    // A form for several numbers that does not show the number is a wrong text for most of them.
                    if (numbers.size() > 1) QVERIFY2(shown.contains(QString::number(n)) || shown.contains(localized), detail.constData());
                    QVERIFY2(!shown.contains("%n"), detail.constData());
                    QVERIFY2(!shown.contains(not_an_argument), detail.constData());
                    ++checked;
                }
            }
        }

        for (const auto& row : data.value("plain").toArray()) {
            const QJsonArray message = row.toArray();
            const QByteArray context{message.at(0).toString().toUtf8()};
            const QByteArray source{message.at(1).toString().toUtf8()};
            const QByteArray comment{message.at(2).toString().toUtf8()};
            const QString shown{QCoreApplication::translate(context.constData(), source.constData(), Disambiguation(comment))};
            const QByteArray where{name + ": " + context + ": " + source + ": " + shown.toUtf8()};
            QVERIFY2(shown == message.at(3).toString(), where.constData());
            ++checked;
        }

        // A draft is kept in the catalog for a translator or reviewer. It must not be in the program.
        for (const auto& row : data.value("drafts").toArray()) {
            const QJsonArray message = row.toArray();
            const QByteArray context{message.at(0).toString().toUtf8()};
            const QByteArray source{message.at(1).toString().toUtf8()};
            const QByteArray comment{message.at(2).toString().toUtf8()};
            const QByteArray where{name + ": draft in the program: " + context + ": " + source};
            const QList<int> numbers{message.at(3).toBool() ? QList<int>{0, 1, 2, 5, 11, 21, 100} : QList<int>{-1}};
            for (const int n : numbers) {
                QVERIFY2(translator.translate(context.constData(), source.constData(), Disambiguation(comment), n).isEmpty(), where.constData());
                ++checked;
            }
        }

        QVERIFY(QCoreApplication::removeTranslator(&translator));
    }
    QVERIFY(checked > 1000);
}

// Qt's own texts, such as the buttons of a message box. A program with Qt linked
// in has the translations of the Qt base modules built in, and shows them.
void TranslationTests::qtTexts()
{
#ifdef BELLS_QT_TRANSLATIONS
    Q_INIT_RESOURCE(qt_translations);

    // A text of Qt, and the context Qt has it in. Not written into the calls below:
    // lupdate would take it for a text of this program and put it into the catalogs.
    const char* const theme{"QPlatformTheme"};
    const char* const cancel{"Cancel"};

    // The languages Qt 6.8 has its base texts in. A file that is missing from the build is
    // noticed here; when a new version of Qt has another language, this list gets it, and
    // the one in src/qt/CMakeLists.txt.
    const QStringList languages{"ar", "bg", "ca", "cs", "da", "de", "en", "es", "fa", "fi", "fr", "gd", "he", "hr", "hu", "it",
                                "ja", "ka", "ko", "lg", "lv", "nl", "nn", "pl", "pt_BR", "ru", "sk", "sv", "tr", "uk", "zh_CN", "zh_TW"};
    QStringList expected;
    for (const QString& language : languages) expected << "qtbase_" + language + ".qm";
    QStringList files{QDir(":/qt_translations").entryList()};
    files.sort();
    expected.sort();
    QCOMPARE(files, expected);

    // Every file is one that Qt can read. Read from the program itself, and not as the
    // program does: on a machine that has the Qt directory, a file that is broken here
    // would be made up for by the one there.
    // English and Slovak have no text for the Cancel button; the others show it translated.
    for (const QString& language : languages) {
        QTranslator translator;
        QVERIFY2(translator.load("qtbase_" + language, ":/qt_translations/"), qPrintable(language));
        QCOMPARE(translator.filePath(), ":/qt_translations/qtbase_" + language + ".qm");
        const bool translated{!translator.translate(theme, cancel).isEmpty()};
        QVERIFY2(translated == (language != "en" && language != "sk"), qPrintable(language));
    }

    // German, as the program loads it, and what a message box shows with it.
    QTranslator german;
    QVERIFY(GUIUtil::LoadQtTranslation(german, "de"));
    QCOMPARE(german.translate(theme, cancel), QString("Abbrechen"));
    {
        const QDialogButtonBox english{QDialogButtonBox::Yes | QDialogButtonBox::Cancel};
        QCOMPARE(english.button(QDialogButtonBox::Cancel)->text(), QString("Cancel"));
    }
    QApplication::installTranslator(&german);
    {
        const QDialogButtonBox box{QDialogButtonBox::Yes | QDialogButtonBox::Cancel};
        QCOMPARE(box.button(QDialogButtonBox::Cancel)->text(), QString("Abbrechen"));
        QCOMPARE(box.button(QDialogButtonBox::Yes)->text(), QString("&Ja"));
    }
    QApplication::removeTranslator(&german);

    // A language with a territory. The program asks for "pt" first, which Qt does not have.
    QTranslator base, territory;
    QVERIFY(!GUIUtil::LoadQtTranslation(base, "pt"));
    QVERIFY(GUIUtil::LoadQtTranslation(territory, "pt_BR"));
    QCOMPARE(territory.translate(theme, cancel), QString("Cancelar"));
    QTranslator chinese;
    QVERIFY(GUIUtil::LoadQtTranslation(chinese, "zh_CN"));
    QVERIFY(chinese.translate(theme, cancel) != QString("Cancel"));
#else
    QSKIP("Qt's translations are not built into this program: it uses an installed Qt.");
#endif
}

// The keys that the forms and the constructors give to buttons. They are no texts for
// translators, so they are the same in every language; what is checked is that the widget
// has its key once it is built, and that the key works.
void TranslationTests::shortcuts()
{
    Q_INIT_RESOURCE(bells_locale);
    QStringList languages{QDir(":/translations").entryList()};
    languages.sort();
    QVERIFY(languages.size() >= 100);
    const std::unique_ptr<const PlatformStyle> platform_style{PlatformStyle::instantiate("other")};

    for (const QString& language : languages) {
        const QByteArray name{language.toUtf8()};
        QTranslator translator;
        QVERIFY2(translator.load(language, ":/translations/"), name.constData());
        QApplication::installTranslator(&translator);
        {
            // The Hide button of the synchronization overlay: Esc. The button has a text, and
            // Qt takes the key of a button away when its text is set after the key.
            QWidget window;
            window.resize(640, 480);
            ModalOverlay overlay{/*enable_wallet=*/true, &window};
            QPushButton* hide{overlay.findChild<QPushButton*>("closeButton")};
            QVERIFY2(hide->shortcut() == QKeySequence(Qt::Key_Escape), name.constData());

            window.show();
            window.activateWindow();
            QVERIFY2(QTest::qWaitForWindowActive(&window), name.constData());
            overlay.showHide(/*hide=*/false, /*userRequested=*/true);
            QVERIFY2(overlay.isLayerVisible(), name.constData());
            QTest::keyClick(&window, Qt::Key_Escape);
            // The button is pressed a moment after its key.
            QTRY_VERIFY2(!overlay.isLayerVisible(), name.constData());
        }
#ifdef ENABLE_WALLET
        {
            const SendCoinsEntry entry{platform_style.get()};
            QVERIFY2(entry.findChild<QToolButton*>("addressBookButton")->shortcut() == QKeySequence(Qt::ALT | Qt::Key_A), name.constData());
            QVERIFY2(entry.findChild<QToolButton*>("pasteButton")->shortcut() == QKeySequence(Qt::ALT | Qt::Key_P), name.constData());
            const SignVerifyMessageDialog sign{platform_style.get(), nullptr};
            QVERIFY2(sign.findChild<QPushButton*>("addressBookButton_SM")->shortcut() == QKeySequence(Qt::ALT | Qt::Key_A), name.constData());
            QVERIFY2(sign.findChild<QPushButton*>("pasteButton_SM")->shortcut() == QKeySequence(Qt::ALT | Qt::Key_P), name.constData());
            QVERIFY2(sign.findChild<QPushButton*>("addressBookButton_VM")->shortcut() == QKeySequence(Qt::ALT | Qt::Key_A), name.constData());
        }
#endif // ENABLE_WALLET
        QApplication::removeTranslator(&translator);
    }
}
