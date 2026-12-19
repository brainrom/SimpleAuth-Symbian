// SimpleAuth - a two-factor authenticator (TOTP/HOTP) for Symbian Anna/Belle.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
//
// Opens the app's settings in the right place for the platform. On Symbian the
// settings must live in the app's private folder; older versions kept them in
// the public UserScope location, so they are moved there once on first start.
// Desktop builds keep using SA_SETTINGS or QSettings' normal user location.
#ifndef SETTINGSSTORE_H
#define SETTINGSSTORE_H

#include <QString>

class QObject;
class QSettings;

namespace SettingsStore
{
    /// Copies every key from legacy to destination, verifies the copy and
    /// removes the legacy file. Does nothing and returns false if destination
    /// already contains settings or legacy is empty. On failure destination is
    /// left empty and legacy is kept.
    bool migrate(QSettings &legacy, QSettings &destination);
    /// Opens the settings for the given organization/application names,
    /// migrating a legacy Symbian UserScope file when the private destination
    /// has no settings yet. Caller owns the result.
    QSettings *open(const QString &organization, const QString &application, QObject *parent = 0);
}

#endif // SETTINGSSTORE_H
