/* Uses the Wine modules that have a unix side: ws2_32, bcrypt (GnuTLS), crypt32, secur32 (Schannel), win32u
 * (FreeType text metrics). Exit code 45 when all of them answer. */
#include <winsock2.h>
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#define SECURITY_WIN32
#include <security.h>
#include <schannel.h>
#include <stdio.h>

static int fails;
static void check(const char *what, int ok) { printf("%s %s\n", ok ? "ok  " : "FAIL", what); if (!ok) fails++; }

int main(void)
{
    WSADATA wsa;
    check("WSAStartup", !WSAStartup(MAKEWORD(2, 2), &wsa));
    SOCKET srv = socket(AF_INET, SOCK_STREAM, 0), cli = socket(AF_INET, SOCK_STREAM, 0), acc;
    struct sockaddr_in a = {0};
    int len = sizeof a;
    char got[8] = "";
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    check("bind and listen", !bind(srv, (void *)&a, sizeof a) && !listen(srv, 1) && !getsockname(srv, (void *)&a, &len));
    check("connect", !connect(cli, (void *)&a, sizeof a));
    acc = accept(srv, NULL, NULL);
    check("loopback round trip", send(cli, "ping", 5, 0) == 5 && recv(acc, got, 5, MSG_WAITALL) == 5 && !strcmp(got, "ping"));
    closesocket(acc); closesocket(cli); closesocket(srv);

    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    UCHAR hash[32] = {1, 2, 3}, sig[128];
    ULONG n = 0;
    check("ECDSA P256 provider", !BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0));
    check("key pair", !BCryptGenerateKeyPair(alg, &key, 256, 0) && !BCryptFinalizeKeyPair(key, 0));
    check("sign", !BCryptSignHash(key, NULL, hash, sizeof hash, sig, sizeof sig, &n, 0) && n == 64);
    check("verify", !BCryptVerifySignature(key, NULL, hash, sizeof hash, sig, n, 0));

    HCERTSTORE store = CertOpenSystemStoreA(0, "ROOT");
    PCCERT_CONTEXT c = NULL;
    int certs = 0;
    while (store && (c = CertEnumCertificatesInStore(store, c))) certs++;
    check("root certificates", certs > 50);

    SCHANNEL_CRED cred = {0};
    CredHandle h;
    TimeStamp ts;
    cred.dwVersion = SCHANNEL_CRED_VERSION;
    check("Schannel credentials", AcquireCredentialsHandleA(NULL, (char *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL,
                                                            &cred, NULL, NULL, &h, &ts) == SEC_E_OK);

    HDC dc = CreateCompatibleDC(NULL);
    SIZE sz = {0};
    HFONT font = CreateFontA(20, 0, 0, 0, 400, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, "Tahoma");
    SelectObject(dc, font);
    check("text extent from a TrueType font", GetTextExtentPoint32A(dc, "i386", 4, &sz) && sz.cx > 10 && sz.cy > 10);
    printf("modules: %s, pointer %d bytes, certificates %d, text %ldx%ld\n", fails ? "FAIL" : "PASS",
           (int)sizeof(void *), certs, sz.cx, sz.cy);
    return fails ? 1 : 45;
}
