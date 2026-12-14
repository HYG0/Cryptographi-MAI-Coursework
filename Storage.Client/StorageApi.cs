using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Storage.Contracts;

namespace Storage.Client;

internal sealed class StorageApi(HttpClient http)
{
    public bool LoggedIn => http.DefaultRequestHeaders.Authorization is not null;
    public void Logout() => http.DefaultRequestHeaders.Authorization = null;

    private void Check(HttpResponseMessage response)
    {
        if (response.IsSuccessStatusCode)

            return;

        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            Logout();
            throw new InvalidDataException("Вход не выполнен или сеанс истёк. Проверьте логин и пароль и войдите снова.");
        }
        string message = response.StatusCode switch
        {
            HttpStatusCode.Conflict => "Логин или путь уже занят.",
            HttpStatusCode.NotFound => "Объект отсутствует.",
            HttpStatusCode.RequestEntityTooLarge => "Слишком большой файл.",
            HttpStatusCode.BadRequest => "Проверьте логин, пароль или путь файла.",
            _ => response.ReasonPhrase ?? "Ошибка сервера."
        };
        throw new InvalidDataException($"HTTP {(int)response.StatusCode}. {message}");
    }

    public async Task Authenticate(Credentials credentials, bool register)
    {
        using var response = await http.PostAsJsonAsync(register ? "api/register" : "api/login", credentials);
        Check(response);
        if (!register)
        {
            var session = await response.Content.ReadFromJsonAsync<Session>() ?? throw new JsonException();
            http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", session.Token);
        }
    }

    public async Task<StoredFile[]> List()
    {
        using var response = await http.GetAsync("api/files");
        Check(response);

        return await response.Content.ReadFromJsonAsync<StoredFile[]>() ?? throw new JsonException();
    }

    public async Task<StoredFile> Upload(string path, byte[] container)
    {
        using var body = new ByteArrayContent(container);
        body.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        using var response = await http.PostAsync("api/files?path=" + Uri.EscapeDataString(path), body);
        Check(response);

        return await response.Content.ReadFromJsonAsync<StoredFile>() ?? throw new JsonException();
    }

    public async Task<byte[]> Download(long id)
    {
        using var response = await http.GetAsync($"api/files/{id}", HttpCompletionOption.ResponseHeadersRead);
        Check(response);
        using var timeout = new CancellationTokenSource(http.Timeout);
        await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);

        return await ReadLimited(stream, Limits.Container, timeout.Token);
    }

    public static async Task<byte[]> ReadLimited(Stream stream, int limit, CancellationToken ct = default)
    {
        using var output = new MemoryStream();
        var buffer = new byte[65536];
        int n;
        while ((n = await stream.ReadAsync(buffer, ct)) != 0)
        {
            if (output.Length + n > limit)
                throw new InvalidDataException("Превышен допустимый размер файла.");
            await output.WriteAsync(buffer.AsMemory(0, n), ct);
        }

        return output.ToArray();
    }

    public async Task Delete(long id)
    {
        using var response = await http.DeleteAsync($"api/files/{id}");
        Check(response);
    }
}
