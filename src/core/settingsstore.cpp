// SimpleAuth - a two-factor authenticator (TOTP/HOTP) for Symbian Anna/Belle.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#include "settingsstore.h"

#include <QFile>
#include <QSettings>
#include <QStringList>

bool SettingsStore::migrate(QSettings &legacy, QSettings &destination)
{
    if (!destination.allKeys().isEmpty()) return false;
    const QStringList keys = legacy.allKeys();
    if (keys.isEmpty()) return false;

    for (int i = 0; i < keys.size(); ++i)
        destination.setValue(keys.at(i), legacy.value(keys.at(i)));
    destination.sync();

    bool ok = destination.status() == QSettings::NoError;
    if (ok) {
        const QStringList copied = destination.allKeys();
        if (copied.size() != keys.size()) {
            ok = false;
        } else {
            for (int i = 0; i < keys.size(); ++i) {
                const QString key = keys.at(i);
                if (!destination.contains(key) || destination.value(key) != legacy.value(key)) {
                    ok = false;
                    break;
                }
            }
        }
    }

    if (!ok) {
        destination.clear();
        destination.sync();
        const QString destinationFile = destination.fileName();
        if (!destinationFile.isEmpty()) QFile::remove(destinationFile);
        return false;
    }

    // The copy is verified in the private location; remove the old public file.
    // If it cannot be removed, at least clear its keys so no old data stays there.
    const QString legacyFile = legacy.fileName();
    if (!legacyFile.isEmpty() && !QFile::remove(legacyFile)) {
        legacy.clear();
        legacy.sync();
        QFile::remove(legacyFile);
    }
    return true;
}

QSettings *SettingsStore::open(const QString &organization, const QString &application, QObject *parent)
{
#ifndef Q_OS_SYMBIAN
    const QByteArray settingsFile = qgetenv("SA_SETTINGS");
    if (!settingsFile.isEmpty())
        return new QSettings(QString::fromLocal8Bit(settingsFile), QSettings::IniFormat, parent);
    return new QSettings(organization, application, parent);
#else
    QSettings *settings = new QSettings(QSettings::SystemScope,
                                        organization, application, parent);
    if (settings->allKeys().isEmpty()) {
        QSettings legacy(QSettings::UserScope, organization, application);
        if (!legacy.allKeys().isEmpty())
            migrate(legacy, *settings);
    }
    return settings;
#endif
}
