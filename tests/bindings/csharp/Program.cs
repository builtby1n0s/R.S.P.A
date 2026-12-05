using System;
using System.Linq;
using System.Security.Cryptography;
using Rspa;
var key = new byte[32];
using var sender = new Sealer(key);
using var receiver = new Opener(key);
CryptographicOperations.ZeroMemory(key);
byte[] aad = { 1, 0, 2 };
foreach (int size in new[] { 0, 3, 65536 }) {
    byte[] clear = new byte[size];
    var wire = sender.Seal(aad, clear);
    if (wire.Length != size + 73 || wire[0] != 3 || !receiver.Open(aad, wire).SequenceEqual(clear))
        throw new Exception("round trip failed");
    wire[^1] ^= 1;
    try { receiver.Open(aad, wire); throw new Exception("tampering accepted"); }
    catch (RecordException e) when (e.Status == 2) {}
}
Console.WriteLine("C# ABI contract passed");
