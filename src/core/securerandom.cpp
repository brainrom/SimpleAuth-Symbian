// SimpleAuth - a two-factor authenticator (TOTP/HOTP) for Symbian Anna/Belle.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#include "securerandom.h"

#if defined(Q_OS_SYMBIAN)
#include <random.h>
#elif defined(Q_OS_WIN)
#include <windows.h>
#include <wincrypt.h>
#else
#include <QFile>
#endif

QByteArray SecureRandom::bytes(int count)
{
    if (count <= 0) return QByteArray();
    QByteArray out(count, '\0');
#if defined(Q_OS_SYMBIAN)
    TPtr8 dest(reinterpret_cast<TUint8 *>(out.data()), count, count);
    TInt err = KErrNone;
    TRAP(err, TRandom::SecureRandomL(dest));
    if (err != KErrNone) return QByteArray();
#elif defined(Q_OS_WIN)
    HCRYPTPROV prov = 0;
    if (!CryptAcquireContextW(&prov, 0, 0, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
        return QByteArray();
    const BOOL ok = CryptGenRandom(prov, DWORD(count), reinterpret_cast<BYTE *>(out.data()));
    CryptReleaseContext(prov, 0);
    if (!ok) return QByteArray();
#else
    QFile f(QLatin1String("/dev/urandom"));
    if (!f.open(QIODevice::ReadOnly) || f.read(out.data(), count) != count) return QByteArray();
#endif
    return out;
}
