using Storage.Contracts;
using static Storage.Server.Database;

namespace Storage.Server;

internal sealed class FileStore(Database database, string directory)
{
    internal static bool ValidPath(string? path) =>
        path is { Length: > 1 and <= 512 } && path[0] == '/' && !path.Contains('\\') &&
        !path.Any(char.IsControl) && path[1..].Split('/').All(part => part is not ("" or "." or ".."));

    public StoredFile[] List(long owner)
    {
        using var db = database.Open();
        using var query = Command(db,
            "SELECT Id,Path,SizeBytes FROM Files WHERE UserId=$u AND State='ready' ORDER BY Path",
            ("$u", owner));
        using var rows = query.ExecuteReader();
        var result = new List<StoredFile>();
        while (rows.Read())
            result.Add(new(rows.GetInt64(0), rows.GetString(1), rows.GetInt64(2)));

        return result.ToArray();
    }

    public async Task<IResult> Upload(long owner, string? path, HttpRequest request, CancellationToken ct)
    {
        if (!ValidPath(path))

            return Results.BadRequest("Нужен абсолютный путь вида /docs/file.bin.");

        if (request.ContentLength > Limits.Container)

            return Results.StatusCode(413);

        if (!string.Equals(request.ContentType, "application/octet-stream", StringComparison.OrdinalIgnoreCase))

            return Results.StatusCode(415);

        string name = Guid.NewGuid().ToString("N");
        string target = Path.Combine(directory, name);
        long id;
        using (var db = database.Open())
        using (var insert = Command(db, """
            INSERT INTO Files(UserId,Path,ObjectName,SizeBytes,State) VALUES ($u,$p,$n,0,'pending')
            ON CONFLICT(UserId,Path) DO NOTHING RETURNING Id
            """, ("$u", owner), ("$p", path!), ("$n", name)))
        {
            if (insert.ExecuteScalar() is not long inserted)

                return Results.Conflict("Путь уже занят.");

            id = inserted;
        }

        bool published = false;
        try
        {
            long size = 0;
            await using (var output = new FileStream(
                target, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, true))
            {
                var buffer = new byte[65536];
                int read;
                while ((read = await request.Body.ReadAsync(buffer, ct)) > 0)
                {
                    size += read;
                    if (size > Limits.Container)

                        return Results.StatusCode(413);

                    await output.WriteAsync(buffer.AsMemory(0, read), ct);
                }
            }
            if (size == 0)

                return Results.BadRequest("Пустое тело запроса.");

            using var db = database.Open();
            using var ready = Command(db, "UPDATE Files SET SizeBytes=$s,State='ready' WHERE Id=$id",
                ("$s", size), ("$id", id));
            ready.ExecuteNonQuery();
            published = true;

            return Results.Created($"/api/files/{id}", new StoredFile(id, path!, size));
        }
        finally
        {
            if (!published)
                RemoveObject(id, name);
        }
    }

    public IResult Download(long owner, long id)
    {
        using var db = database.Open();
        using var query = Command(db, "SELECT ObjectName FROM Files WHERE UserId=$u AND Id=$id AND State='ready'",
            ("$u", owner), ("$id", id));
        if (query.ExecuteScalar() is not string name)

            return Results.NotFound();

        try
        {
            var stream = new FileStream(Path.Combine(directory, name), FileMode.Open, FileAccess.Read,
                FileShare.Read | FileShare.Delete, 65536, true);

            return Results.Stream(stream, "application/octet-stream");
        }
        catch (FileNotFoundException)
        {

            return Results.NotFound();
        }
    }

    public IResult Delete(long owner, long id)
    {
        string name;
        using (var db = database.Open())
        using (var mark = Command(db, """
            UPDATE Files SET State='deleting' WHERE UserId=$u AND Id=$id AND State='ready' RETURNING ObjectName
            """, ("$u", owner), ("$id", id)))
        {
            if (mark.ExecuteScalar() is not string stored)

                return Results.NotFound();

            name = stored;
        }
        RemoveObject(id, name);

        return Results.NoContent();
    }

    private void RemoveObject(long id, string name)
    {
        File.Delete(Path.Combine(directory, name));
        using var db = database.Open();
        using var delete = Command(db, "DELETE FROM Files WHERE Id=$id AND State IN ('pending','deleting')",
            ("$id", id));
        delete.ExecuteNonQuery();
    }

    public void Recover()
    {
        using var db = database.Open();
        using var query = Command(db, "SELECT Id,ObjectName FROM Files WHERE State != 'ready'");
        var unfinished = new List<(long Id, string Name)>();
        using (var rows = query.ExecuteReader())
            while (rows.Read())
                unfinished.Add((rows.GetInt64(0), rows.GetString(1)));
        foreach (var item in unfinished)
            RemoveObject(item.Id, item.Name);
    }
}
