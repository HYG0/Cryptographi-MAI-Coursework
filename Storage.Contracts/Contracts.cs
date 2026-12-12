namespace Storage.Contracts;

public sealed record Credentials(string Login, string Password);
public sealed record Session(string Token, DateTimeOffset ExpiresAtUtc);
public sealed record StoredFile(long Id, string Path, long SizeBytes);
public static class Limits
{
    public const int Plaintext = 16 * 1024 * 1024;
    public const int Container = Plaintext + 85; // 53 байта заголовка и тега, 16 байт вектора инициализации и 16 байт дополнения
}
