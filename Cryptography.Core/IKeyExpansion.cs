namespace Cryptography.Core;

public interface IKeyExpansion
{
    byte[][] KeysGen(byte[] key);
}

public interface IBlockTransformation
{
    byte[] Transform(byte[] block, byte[] roundKey);
}

public interface ISymmetricCipher
{
    int BlockSize { get; }
    void SetKey(byte[] key);
    byte[] EncryptBlock(byte[] block);
    byte[] DecryptBlock(byte[] block);
}
