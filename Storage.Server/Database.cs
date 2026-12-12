using Microsoft.Data.Sqlite;

namespace Storage.Server;

internal sealed class Database
{
    private readonly string connectionString;

    public Database(string directory)
    {
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = Path.Combine(directory, "storage.sqlite"),
            ForeignKeys = true
        }.ToString();
        using var db = Open();
        using var schema = Command(db, """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS Users (
                Id INTEGER PRIMARY KEY,
                NormalizedLogin TEXT NOT NULL UNIQUE,
                Salt BLOB NOT NULL, PasswordHash BLOB NOT NULL, Iterations INTEGER NOT NULL CHECK(Iterations > 0)
            );
            CREATE TABLE IF NOT EXISTS Sessions (
                TokenHash BLOB PRIMARY KEY NOT NULL, UserId INTEGER NOT NULL REFERENCES Users(Id),
                ExpiresAtUtc INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS IX_Sessions_User ON Sessions(UserId);
            CREATE TABLE IF NOT EXISTS Files (
                Id INTEGER PRIMARY KEY AUTOINCREMENT, UserId INTEGER NOT NULL REFERENCES Users(Id),
                Path TEXT NOT NULL, ObjectName TEXT NOT NULL UNIQUE, SizeBytes INTEGER NOT NULL CHECK(SizeBytes >= 0),
                State TEXT NOT NULL CHECK(State IN ('pending','ready','deleting')), UNIQUE(UserId,Path)
            );
            """);
        schema.ExecuteNonQuery();
    }

    public SqliteConnection Open()
    {
        var connection = new SqliteConnection(connectionString);
        connection.Open();

        return connection;
    }

    public static SqliteCommand Command(
        SqliteConnection db, string sql, params (string Name, object Value)[] parameters)
    {
        var command = db.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters)
            command.Parameters.AddWithValue(name, value);

        return command;
    }
}
