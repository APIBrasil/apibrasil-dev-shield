using System;
using System.Collections.Generic;

namespace DevShield
{
    internal static class Check
    {
        public static int Count { get; private set; }

        public static void True(bool condition, string label)
        {
            if (!condition) throw new InvalidOperationException(label);
            Count++;
        }

        public static void Equal<T>(T expected, T actual, string label)
        {
            True(EqualityComparer<T>.Default.Equals(expected, actual),
                 label + " (esperado " + expected + ", recebido " + actual + ")");
        }
    }
}
