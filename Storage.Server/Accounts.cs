using System.Security.Cryptography;
using Microsoft.AspNetCore.WebUtilities;
using Storage.Contracts;
using static Storage.Server.Database;

namespace Storage.Server;

internal sealed class Accounts(Database database)
{
    private const int Iterations = 600_000;

    public IResult Authenticate(Credentials request, bool register)
    {
        string login = request.Login?.Trim().ToLowerInvariant() ?? "";
        if (login.Length is < 1 or > 64 || login.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '_') ||
            string.IsNullOrEmpty(request.Password) || request.Password.Length > 256)

            return Results.BadRequest("Логин: от 1 до 64 латинских букв, цифр или _. Пароль: от 1 до 256 символов.");

        using var db = database.Open();
        if (register)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            using var insert = Command(db, """
                INSERT INTO Users(NormalizedLogin,Salt,PasswordHash,Iterations) VALUES ($login,$salt,$hash,$n)
                ON CONFLICT(NormalizedLogin) DO NOTHING
                """,
                ("$login", login),
                ("$salt", salt),
                ("$hash", Hash(request.Password, salt, Iterations)),
                ("$n", Iterations));

            return insert.ExecuteNonQuery() == 1 ? Results.StatusCode(201) : Results.Conflict("Логин уже занят.");
        }

        using var query = Command(db,
            "SELECT Id,Salt,PasswordHash,Iterations FROM Users WHERE NormalizedLogin=$login",
            ("$login", login));
        long userId;
        using (var row = query.ExecuteReader())
        {
            if (!row.Read() || !CryptographicOperations.FixedTimeEquals((byte[])row[2],
                    Hash(request.Password, (byte[])row[1], row.GetInt32(3))))

                return Results.Unauthorized();

            userId = row.GetInt64(0);
        }
        byte[] token = RandomNumberGenerator.GetBytes(32);
        var expiry = DateTimeOffset.UtcNow.AddHours(24);
        using var session = Command(db, """
            DELETE FROM Sessions WHERE ExpiresAtUtc <= $now;
            INSERT INTO Sessions(TokenHash,UserId,ExpiresAtUtc) VALUES ($hash,$id,$expiry)
            """, ("$now", DateTimeOffset.UtcNow.ToUnixTimeSeconds()), ("$hash", SHA256.HashData(token)),
            ("$id", userId), ("$expiry", expiry.ToUnixTimeSeconds()));
        session.ExecuteNonQuery();

        return Results.Ok(new Session(WebEncoders.Base64UrlEncode(token), expiry));
    }

    private static byte[] Hash(string password, byte[] salt, int rounds) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, rounds, HashAlgorithmName.SHA256, 32);

    public long? Owner(string authorization)
    {
        if (!authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) || authorization.Length != 50)

            return null;

        byte[] token;
        try
        {
            token = WebEncoders.Base64UrlDecode(authorization[7..]);
        }
        catch (FormatException)
        {

            return null;
        }
        using var db = database.Open();
        using var query = Command(db, "SELECT UserId FROM Sessions WHERE TokenHash=$hash AND ExpiresAtUtc > $now",
            ("$hash", SHA256.HashData(token)), ("$now", DateTimeOffset.UtcNow.ToUnixTimeSeconds()));

        return query.ExecuteScalar() as long?;
    }
}
