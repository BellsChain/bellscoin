// Copyright (c) 2026 The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_TEST_TRANSLATIONTESTS_H
#define BITCOIN_QT_TEST_TRANSLATIONTESTS_H

#include <QObject>
#include <QTest>

/** Loads every compiled translation catalog as the program does and checks what Qt returns. */
class TranslationTests : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void catalogs();
    void fallback();
    void qtTexts();
    void shortcuts();
};

#endif // BITCOIN_QT_TEST_TRANSLATIONTESTS_H
