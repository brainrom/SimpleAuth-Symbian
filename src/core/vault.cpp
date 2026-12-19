// SimpleAuth - a two-factor authenticator (TOTP/HOTP) for Symbian Anna/Belle.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#include "vault.h"
#include "aes.h"
#include "hash.h"
#include "securerandom.h"

#include <QTime>

void VaultKeys::clear()
{
    encryption.clear();
    authentication.clear();
}

VaultKeys Vault::derive(const QString &secret, const QByteArray &salt, int iterations)
{
    const QByteArray password = secret.toUtf8();
    const QByteArray material = Hash::pbkdf2Sha256(password, salt, iterations, 64);
    VaultKeys keys;
    keys.encryption = material.left(32);
    keys.authentication = material.mid(32, 32);
    return keys;
}

QByteArray Vault::checkValue(const VaultKeys &keys)
{
    return Hash::hmac(Hash::Sha256, keys.authentication, QByteArray("SimpleAuth vault check v1"));
}

QByteArray Vault::seal(const VaultKeys &keys, const QByteArray &plain)
{
    const QByteArray iv = SecureRandom::bytes(Vault::IvSize);
    if (iv.size() != Vault::IvSize || keys.isNull()) return QByteArray();
    const QByteArray body = iv + Aes::ctr(keys.encryption, iv, plain);
    return body + Hash::hmac(Hash::Sha256, keys.authentication, body);
}

bool Vault::open(const VaultKeys &keys, const QByteArray &sealed, QByteArray *plain)
{
    if (keys.isNull() || sealed.size() < Vault::IvSize + Vault::MacSize) return false;
    const QByteArray body = sealed.left(sealed.size() - Vault::MacSize);
    if (!Hash::equalConstantTime(Hash::hmac(Hash::Sha256, keys.authentication, body), sealed.right(Vault::MacSize)))
        return false;
    *plain = Aes::ctr(keys.encryption, body.left(Vault::IvSize), body.mid(Vault::IvSize));
    return true;
}

namespace
{
const char BackupMagic[] = "SAUTHBK1";
const int BackupMagicSize = 8;
const int BackupHeaderSize = BackupMagicSize + 1 + 4 + Vault::SaltSize;
}

QByteArray Vault::packBackup(const Backup &backup)
{
    QByteArray out(BackupMagic, BackupMagicSize);
    out.append(char(backup.passphrase ? 1 : 0));
    const quint32 n = quint32(backup.iterations);
    out.append(char(n >> 24)).append(char(n >> 16)).append(char(n >> 8)).append(char(n));
    out.append(backup.salt);
    out.append(backup.sealed);
    return out;
}

bool Vault::unpackBackup(const QByteArray &data, Backup *backup)
{
    if (data.size() < BackupHeaderSize + Vault::IvSize + Vault::MacSize || !data.startsWith(QByteArray(BackupMagic, BackupMagicSize)))
        return false;
    const uchar kind = uchar(data.at(BackupMagicSize));
    if (kind > 1) return false;
    const uchar *p = reinterpret_cast<const uchar *>(data.constData()) + BackupMagicSize + 1;
    const quint32 n = (quint32(p[0]) << 24) | (quint32(p[1]) << 16) | (quint32(p[2]) << 8) | quint32(p[3]);
    if (n == 0 || n > quint32(Vault::MaxIterations)) return false;
    backup->passphrase = kind == 1;
    backup->iterations = int(n);
    backup->salt = data.mid(BackupMagicSize + 5, SaltSize);
    backup->sealed = data.mid(BackupHeaderSize);
    return true;
}

int Vault::calibrate(int targetMs)
{
    // Grow the trial until it lasts long enough to time reliably.
    int trial = 1000;
    int elapsed = 0;
    for (;;) {
        QTime t;
        t.start();
        Hash::pbkdf2Sha256("calibration", "0123456789abcdef", trial, 64);
        elapsed = t.elapsed();
        if (elapsed >= 50 || trial >= Vault::MaxIterations) break;
        trial *= 4;
    }
    // Derivation makes 64 bytes = two PBKDF2 blocks, as the trial did, so the scale holds.
    const qint64 n = elapsed > 0 ? qint64(trial) * targetMs / elapsed : Vault::MaxIterations;
    return int(qBound(qint64(Vault::MinIterations), n, qint64(Vault::MaxIterations)));
}
