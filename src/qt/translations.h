// Copyright (c) 2026 The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_TRANSLATIONS_H
#define BITCOIN_QT_TRANSLATIONS_H

#include <QTranslator>

namespace GUIUtil {
/** Own the installed dictionaries across both startup language selections. */
class Translations
{
    QTranslator m_english;
    QTranslator m_qt_base;
    QTranslator m_qt;
    QTranslator m_base;
    QTranslator m_local;

public:
    Translations();
    void load(const QString& locale);
};
} // namespace GUIUtil

#endif // BITCOIN_QT_TRANSLATIONS_H
