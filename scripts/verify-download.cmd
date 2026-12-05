@echo off
rem Checks that a lockDown download is genuine: signed with lockDown's minisign key. Double-click it to check the
rem newest lockDown download in this folder or in Downloads, or drag a download onto it. It says OK or NOT OK.
rem It reads files and nothing else: no internet, nothing installed, nothing changed.
setlocal
set "LD_SELF=%~f0"
set "LD_FILE=%~1"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$s=[IO.File]::ReadAllText($env:LD_SELF); iex ($s.Substring($s.IndexOf('<'+'#PS#>')+6))"
set "LD_RESULT=%ERRORLEVEL%"
echo.
pause
exit /b %LD_RESULT%
<#PS#>
# ---- PowerShell from here on (the lines above are for cmd) ----
$ErrorActionPreference = 'Stop'

# lockDown's public key (minisign.pub in the repo; README "Verifying a download"). It never changes.
$PublicKey = 'RWS2MZMMrRBPYlJ+jpM23W2Loiwi1Vwia2CaHzCmglsLX4AmWAv2GbaT'

# The checker: BLAKE2b-512 and Ed25519 signature checking, as minisign does it. Compiled here from this text by
# Windows' own C# compiler, so there's nothing to download or install.
Add-Type -ReferencedAssemblies System.Numerics -TypeDefinition @'
using System;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;

public static class LdVerify {
    // ---- BLAKE2b-512 (RFC 7693), for minisign's prehashed signatures
    static readonly ulong[] IV = {
        0x6a09e667f3bcc908UL, 0xbb67ae8584caa73bUL, 0x3c6ef372fe94f82bUL, 0xa54ff53a5f1d36f1UL,
        0x510e527fade682d1UL, 0x9b05688c2b3e6c1fUL, 0x1f83d9abfb41bd6bUL, 0x5be0cd19137e2179UL };
    static readonly byte[,] SIGMA = {
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15}, {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
        {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4}, {7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
        {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13}, {2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
        {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11}, {13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
        {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5}, {10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0} };
    static ulong R(ulong x, int n) { return (x >> n) | (x << (64 - n)); }
    static void Compress(ulong[] h, byte[] block, ulong t, bool last) {
        ulong[] m = new ulong[16], v = new ulong[16];
        for (int i = 0; i < 16; i++) m[i] = BitConverter.ToUInt64(block, i * 8);
        for (int i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = IV[i]; }
        v[12] ^= t; if (last) v[14] = ~v[14];
        for (int r = 0; r < 12; r++) {
            int s = r % 10;
            G(v, 0, 4, 8, 12, m[SIGMA[s,0]], m[SIGMA[s,1]]); G(v, 1, 5, 9, 13, m[SIGMA[s,2]], m[SIGMA[s,3]]);
            G(v, 2, 6, 10, 14, m[SIGMA[s,4]], m[SIGMA[s,5]]); G(v, 3, 7, 11, 15, m[SIGMA[s,6]], m[SIGMA[s,7]]);
            G(v, 0, 5, 10, 15, m[SIGMA[s,8]], m[SIGMA[s,9]]); G(v, 1, 6, 11, 12, m[SIGMA[s,10]], m[SIGMA[s,11]]);
            G(v, 2, 7, 8, 13, m[SIGMA[s,12]], m[SIGMA[s,13]]); G(v, 3, 4, 9, 14, m[SIGMA[s,14]], m[SIGMA[s,15]]);
        }
        for (int i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
    }
    static void G(ulong[] v, int a, int b, int c, int d, ulong x, ulong y) {
        v[a] = v[a] + v[b] + x; v[d] = R(v[d] ^ v[a], 32); v[c] = v[c] + v[d]; v[b] = R(v[b] ^ v[c], 24);
        v[a] = v[a] + v[b] + y; v[d] = R(v[d] ^ v[a], 16); v[c] = v[c] + v[d]; v[b] = R(v[b] ^ v[c], 63);
    }
    public static byte[] Blake2b512(Stream input) {
        ulong[] h = (ulong[])IV.Clone();
        h[0] ^= 0x01010040UL;                       // digest 64 bytes, no key, fanout 1, depth 1
        byte[] buf = new byte[128], next = new byte[128];
        int have = Fill(input, buf);
        ulong t = 0;
        while (have == 128) {
            int more = Fill(input, next);
            if (more == 0) break;                   // buf is the last block
            t += 128; Compress(h, buf, t, false);
            byte[] x = buf; buf = next; next = x; have = more;
        }
        t += (ulong)have;
        for (int i = have; i < 128; i++) buf[i] = 0;
        Compress(h, buf, t, true);
        byte[] outp = new byte[64];
        for (int i = 0; i < 8; i++) Buffer.BlockCopy(BitConverter.GetBytes(h[i]), 0, outp, i * 8, 8);
        return outp;
    }
    static int Fill(Stream s, byte[] b) {
        int n = 0;
        while (n < b.Length) { int r = s.Read(b, n, b.Length - n); if (r <= 0) break; n += r; }
        return n;
    }

    // ---- Ed25519 signature checking (RFC 8032 5.1.7)
    static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
    static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
    static readonly BigInteger D = Mod(-121665 * Inv(121666));
    static readonly BigInteger D2 = Mod(2 * D);
    static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);
    static readonly BigInteger[] Base = BasePoint();

    static BigInteger Mod(BigInteger a) { BigInteger r = a % P; return r.Sign < 0 ? r + P : r; }
    static BigInteger Inv(BigInteger a) { return BigInteger.ModPow(Mod(a), P - 2, P); }
    static BigInteger FromLE(byte[] b, int off, int len) {
        byte[] x = new byte[len + 1]; Buffer.BlockCopy(b, off, x, 0, len); return new BigInteger(x);
    }
    static BigInteger[] BasePoint() {
        BigInteger y = Mod(4 * Inv(5));
        BigInteger x = RecoverX(y, 0);
        return new BigInteger[] { x, y, 1, Mod(x * y) };
    }
    static BigInteger RecoverX(BigInteger y, int sign) {
        if (y >= P) return -1;
        BigInteger x2 = Mod((y * y - 1) * Inv(D * y * y + 1));
        if (x2.IsZero) return sign == 0 ? BigInteger.Zero : BigInteger.MinusOne;
        BigInteger x = BigInteger.ModPow(x2, (P + 3) / 8, P);
        if (!Mod(x * x - x2).IsZero) x = Mod(x * SqrtM1);
        if (!Mod(x * x - x2).IsZero) return -1;
        if ((int)(x % 2) != sign) x = P - x;
        return x;
    }
    // Extended coordinates (X, Y, Z, T); the addition formula is complete, so it doubles too.
    static BigInteger[] Add(BigInteger[] p, BigInteger[] q) {
        BigInteger a = Mod((p[1] - p[0]) * (q[1] - q[0])), b = Mod((p[1] + p[0]) * (q[1] + q[0]));
        BigInteger c = Mod(p[3] * D2 * q[3]), d = Mod(2 * p[2] * q[2]);
        BigInteger e = b - a, f = d - c, g = d + c, h = b + a;
        return new BigInteger[] { Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h) };
    }
    static BigInteger[] Mul(BigInteger k, BigInteger[] p) {
        BigInteger[] r = { 0, 1, 1, 0 };
        for (int i = (int)Math.Ceiling(BigInteger.Log(k + 1, 2)) + 1; i >= 0; i--) {
            r = Add(r, r);
            if (!((k >> i) & 1).IsZero) r = Add(r, p);
        }
        return r;
    }
    static byte[] Encode(BigInteger[] p) {
        BigInteger zi = Inv(p[2]), x = Mod(p[0] * zi), y = Mod(p[1] * zi);
        byte[] raw = y.ToByteArray(), outp = new byte[32];
        Buffer.BlockCopy(raw, 0, outp, 0, Math.Min(32, raw.Length));
        if (!x.IsEven) outp[31] |= 0x80;
        return outp;
    }
    public static bool Ed25519(byte[] pk, byte[] msg, byte[] sig) {
        if (pk.Length != 32 || sig.Length != 64) return false;
        byte[] yb = (byte[])pk.Clone(); int sign = yb[31] >> 7; yb[31] &= 0x7f;
        BigInteger ay = FromLE(yb, 0, 32), ax = RecoverX(ay, sign);
        if (ax.Sign < 0) return false;
        BigInteger[] a = { ax, ay, 1, Mod(ax * ay) };
        BigInteger s = FromLE(sig, 32, 32);
        if (s >= L) return false;
        byte[] hin = new byte[64 + msg.Length];
        Buffer.BlockCopy(sig, 0, hin, 0, 32); Buffer.BlockCopy(pk, 0, hin, 32, 32); Buffer.BlockCopy(msg, 0, hin, 64, msg.Length);
        BigInteger k;
        using (SHA512 sha = SHA512.Create()) k = FromLE(sha.ComputeHash(hin), 0, 64) % L;
        // [S]B - [k]A must encode to R.
        BigInteger[] ka = Mul(k, a);
        BigInteger[] neg = { Mod(-ka[0]), ka[1], ka[2], Mod(-ka[3]) };
        byte[] r = Encode(Add(Mul(s, Base), neg));
        for (int i = 0; i < 32; i++) if (r[i] != sig[i]) return false;
        return true;
    }
}
'@

function Say([string]$text, [string]$color) { Write-Host ''; Write-Host "  $text" -ForegroundColor $color }
function Fail([string]$why) {
    Say 'NOT OK' Red
    Write-Host "  $why"
    Write-Host '  Do not install or run this file.'
    exit 1
}

# Which file: the one dragged on, or else the newest lockDown download beside this script or in Downloads.
$file = $env:LD_FILE
if (-not $file) {
    $places = @((Split-Path -Parent $env:LD_SELF), (Join-Path $env:USERPROFILE 'Downloads')) | Select-Object -Unique
    $found = foreach ($p in $places) {
        Get-ChildItem -LiteralPath $p -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^lockdown.*\.(exe|apk|deb|rpm|AppImage)$' }
    }
    $pick = $found | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $pick) {
        Write-Host '  No lockDown download found here or in Downloads. Drag the file you downloaded onto this script.'
        exit 2
    }
    $file = $pick.FullName
}
if ($file -like '*.minisig') { $file = $file.Substring(0, $file.Length - 8) }
Write-Host "  Checking $file"
if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { Fail "There's no file at $file." }
$sigPath = "$file.minisig"
if (-not (Test-Path -LiteralPath $sigPath -PathType Leaf)) {
    Fail "Its signature, $(Split-Path -Leaf $sigPath), isn't next to it. Download that file from the same release too, into the same folder."
}

# minisign's formats: key = "Ed" + key id (8) + public key (32); signature line = algorithm (2) + key id (8) +
# signature (64); then "trusted comment: ..." and a signature over the signature and that comment.
try {
    $key = [Convert]::FromBase64String($PublicKey)
    $lines = @(Get-Content -LiteralPath $sigPath -TotalCount 5)
    if ($lines.Count -lt 4 -or -not $lines[2].StartsWith('trusted comment: ')) { throw 'bad format' }
    $sig = [Convert]::FromBase64String($lines[1].Trim())
    $global = [Convert]::FromBase64String($lines[3].Trim())
} catch { Fail "The signature file isn't a valid minisign signature." }
if ($sig.Length -ne 74 -or $global.Length -ne 64) { Fail "The signature file isn't a valid minisign signature." }

$alg = [Text.Encoding]::ASCII.GetString($sig, 0, 2)
$keyId = [byte[]]$key[2..9]; $sigKeyId = [byte[]]$sig[2..9]
if ([Convert]::ToBase64String($keyId) -ne [Convert]::ToBase64String($sigKeyId)) {
    Fail "It was signed with a different key, not lockDown's."
}
$pk = [byte[]]$key[10..41]
$sigBytes = [byte[]]$sig[10..73]

$stream = [IO.File]::OpenRead($file)
try {
    if ($alg -ceq 'ED') { $msg = [LdVerify]::Blake2b512($stream) }
    elseif ($alg -ceq 'Ed') {
        if ($stream.Length -gt 1GB) { Fail 'The file is too big to check.' }
        $msg = New-Object byte[] $stream.Length; [void]$stream.Read($msg, 0, $msg.Length)
    }
    else { Fail "The signature uses an algorithm minisign doesn't." }
} finally { $stream.Dispose() }

if (-not [LdVerify]::Ed25519($pk, $msg, $sigBytes)) {
    Fail 'The signature does not match: the file was changed after it was signed, or it is not from lockDown.'
}
$comment = $lines[2].Substring('trusted comment: '.Length)
$commentBytes = [Text.Encoding]::UTF8.GetBytes($comment)
if (-not [LdVerify]::Ed25519($pk, ([byte[]]$sigBytes + $commentBytes), $global)) {
    Fail "The signature's comment was changed after it was signed."
}

# Genuine. The signed comment names the version and file: a renamed older release would still be genuine, so say so.
Say 'OK' Green
Write-Host "  This is a genuine lockDown release: $comment"
$name = Split-Path -Leaf $file
if ($comment -notlike "* $name") {
    Write-Host "  Note: it was signed as a different file name than '$name'. Check it is the version you meant to get." -ForegroundColor Yellow
}
exit 0
