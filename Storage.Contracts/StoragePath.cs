namespace Storage.Contracts;

public static class StoragePath
{
    public static bool IsValid(string? path) =>
        path is { Length: > 1 and <= 512 } && path[0] == '/' && !path.Contains('\\') &&
        !path.Any(char.IsControl) && path[1..].Split('/').All(part => part is not ("" or "." or ".."));
}
