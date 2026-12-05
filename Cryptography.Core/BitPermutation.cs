namespace Cryptography.Core;

public enum BitOrder
{
    MostSignificantFirst,
    LeastSignificantFirst
}

public static class BitPermutation
{
    // Нумерация охватывает всю последовательность байтов. В порядке MSB-first отсчёт начинается
    // с крайнего левого бита, а в порядке LSB-first — с крайнего правого.
    // При упаковке результата первым записывается старший бит.
    public static byte[] Permute(byte[] input, IReadOnlyList<int> table, BitOrder order = BitOrder.MostSignificantFirst,
                                 int indexBase = 1)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(table);
        if (indexBase is not (0 or 1))
            throw new ArgumentOutOfRangeException(nameof(indexBase));
        if (!Enum.IsDefined(order))
            throw new ArgumentOutOfRangeException(nameof(order));

        var output = new byte[(table.Count + 7) / 8];
        for (int i = 0; i < table.Count; i++)
        {
            int index = table[i] - indexBase;
            if (index < 0 || index >= input.Length * 8)
                throw new ArgumentOutOfRangeException(nameof(table));
            if (order == BitOrder.LeastSignificantFirst)
                index = input.Length * 8 - 1 - index;
            int bit = (input[index / 8] >> (7 - index % 8)) & 1;
            output[i / 8] |= (byte)(bit << (7 - i % 8));
        }
        return output;
    }
}
