using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Storage.Client;
using Storage.Contracts;
using Storage.Crypto;

Console.OutputEncoding = Encoding.UTF8;
if (args.Length > 1 || !Uri.TryCreate(args.FirstOrDefault() ?? "https://localhost:7443", UriKind.Absolute, out var address)
    || address.Scheme != Uri.UriSchemeHttps)
{
    Console.Error.WriteLine("Адрес сервера задаётся в виде https://localhost:7443.");

    return 2;
}

using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
{
    BaseAddress = address
};
var api = new StorageApi(http);
Console.WriteLine($"Сервер {address}");

while (true)
{
    try
    {
        if (!api.LoggedIn)
        {
            Console.WriteLine("\n1 — Регистрация   2 — Вход   0 — Завершить");
            switch (Input("Команда"))
            {
                case "0":

                    return 0;

                case "1":
                    await Authenticate(true);
                    break;
                case "2":
                    await Authenticate(false);
                    break;
                default:
                    Console.WriteLine("Выберите пункт меню.");
                    break;
            }
        }
        else
        {
            Console.WriteLine("\n1 — Список   2 — Загрузить   3 — Скачать   4 — Удалить   5 — Выйти   0 — Завершить");
            switch (Input("Команда"))
            {
                case "0":

                    return 0;

                case "1":
                    await ShowList();
                    break;
                case "2":
                    await Upload();
                    break;
                case "3":
                    await Download();
                    break;
                case "4":
                    var selected = await SelectFile();
                    if (selected != null &&
                        Input($"Удалить {selected.Path}? Введите «да»").Equals("да", StringComparison.OrdinalIgnoreCase))
                    {
                        await api.Delete(selected.Id);
                        Console.WriteLine($"Удалён {selected.Path}");
                        await ShowList();
                    }
                    break;
                case "5":
                    api.Logout();
                    Console.WriteLine("Сеанс на клиенте закрыт.");
                    break;
                default:
                    Console.WriteLine("Выберите пункт меню.");
                    break;
            }
        }
    }
    catch (EndOfStreamException)
    {

        return 0;
    }
    catch (Exception e) when (e is IOException
        or InvalidDataException
        or HttpRequestException
        or UnauthorizedAccessException
        or ArgumentException
        or JsonException
        or CryptographicException
        or OperationCanceledException
        or NotSupportedException)
    {
        Console.WriteLine($"Операция не выполнена. {e.Message}");
    }
}

static string Input(string prompt)
{
    Console.Write($"{prompt}: ");

    return Console.ReadLine()?.Trim() ?? throw new EndOfStreamException();
}

static string Password(string prompt)
{
    Console.Write($"{prompt}: ");
    if (Console.IsInputRedirected)

        return Console.ReadLine() ?? throw new EndOfStreamException();

    var value = new StringBuilder();
    while (true)
    {
        var key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter)
        {
            Console.WriteLine();

            return value.ToString();
        }
        if (key.Key == ConsoleKey.Backspace && value.Length > 0)
            value.Length--;
        else if (!char.IsControl(key.KeyChar) && value.Length < 257)
            value.Append(key.KeyChar);
    }
}

async Task Authenticate(bool register)
{
    string login = Input("Логин"), password = Password("Пароль");
    if (register && password != Password("Повторите пароль"))
        throw new InvalidDataException("Пароли не совпадают.");
    await api.Authenticate(new Credentials(login, password), register);
    Console.WriteLine(register ? "Регистрация завершена." : "Вход выполнен.");
}

async Task<StoredFile[]> ShowList()
{
    var list = await api.List();
    if (list.Length == 0)
        Console.WriteLine("В хранилище пока нет файлов.");
    for (int i = 0; i < list.Length; i++)
        Console.WriteLine($"{i + 1}. {list[i].Path}    {list[i].SizeBytes} байт");

    return list;
}

async Task<StoredFile?> SelectFile()
{
    var list = await ShowList();
    if (list.Length == 0)

        return null;

    if (!int.TryParse(Input("Номер строки"), out var i) || i < 1 || i > list.Length)
        throw new InvalidDataException("Такой строки нет.");

    return list[i - 1];
}

static FileAlgorithm Algorithm() => Input("Алгоритм (1 — RC5, 2 — Twofish)") switch
{
    "1" => FileAlgorithm.Rc5,
    "2" => FileAlgorithm.Twofish,
    _ => throw new InvalidDataException("Выберите 1 или 2.")
};

static async Task SaveNew(string path, byte[] bytes, bool secret = false)
{
    string destination = Path.GetFullPath(path);
    string temp = Path.Combine(Path.GetDirectoryName(destination)!, Path.GetRandomFileName());
    var options = new FileStreamOptions
    {
        Mode = FileMode.CreateNew,
        Access = FileAccess.Write,
        Share = FileShare.None,
        Options = FileOptions.Asynchronous
    };
    if (secret && !OperatingSystem.IsWindows())
        options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    var stream = new FileStream(temp, options);
    try
    {
        await using (stream)
            await stream.WriteAsync(bytes);
        File.Move(temp, destination, overwrite: false);
    }
    finally
    {
        File.Delete(temp);
    }
}

static async Task<byte[]> ReadKey(string path)
{
    await using var stream = File.OpenRead(path);
    if (stream.Length != 32)
        throw new InvalidDataException("Требуется ключевой файл длиной 32 байта.");
    var key = new byte[32];
    await stream.ReadExactlyAsync(key);

    return key;
}

async Task Upload()
{
    string source = Input("Локальный исходный файл"), path = Input("Путь в хранилище (/каталог/имя)");
    if (!StoragePath.IsValid(path))
        throw new InvalidDataException("Укажите путь в хранилище вида /vault/test.");

    var algorithm = Algorithm();
    string mode = Input("Ключ (1 — прочитать, 2 — создать)");
    if (mode is not ("1" or "2"))
        throw new InvalidDataException("Выберите 1 или 2.");
    string keyPath = Path.GetFullPath(Input("Путь к файлу ключа"));
    if (mode == "2" && File.Exists(keyPath))
        throw new InvalidDataException("Файл ключа уже существует. Выберите «1 — прочитать» или укажите новое имя.");

    await using var stream = File.OpenRead(source);
    if (stream.Length > Limits.Plaintext)
        throw new InvalidDataException("Предел исходного файла — 16 МиБ.");
    byte[] key = mode == "2" ? RandomNumberGenerator.GetBytes(32) : await ReadKey(keyPath);
    try
    {
        var plain = await StorageApi.ReadLimited(stream, Limits.Plaintext);
        var encrypted = await FileContainer.EncryptAsync(plain, key, algorithm);
        if (mode == "2")
            await SaveNew(keyPath, key, true);

        var saved = await api.Upload(path, encrypted);
        Console.WriteLine($"Сохранён {saved.Path} · {saved.SizeBytes} байт");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(key);
    }
}

async Task Download()
{
    var item = await SelectFile();
    if (item == null)

        return;

    var algorithm = Algorithm();
    string keyPath = Input("Путь к файлу ключа"), destination = Input("Новый локальный файл");
    byte[] key = await ReadKey(keyPath);
    try
    {
        byte[] container = await api.Download(item.Id);
        byte[] plain = await FileContainer.DecryptAsync(container, key, algorithm);
        await SaveNew(destination, plain);
        Console.WriteLine($"Восстановлен {destination} · {plain.Length} байт");
        Console.WriteLine($"SHA-256 {Convert.ToHexString(SHA256.HashData(plain))}");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(key);
    }
}
