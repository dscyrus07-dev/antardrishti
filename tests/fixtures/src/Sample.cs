// .NET fixture for Rexa. Built with:
//   C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /optimize+ /out:sample_dotnet.exe Sample.cs
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace Rexa.Fixtures
{
    public enum Shape { Circle = 1, Square = 2, Triangle = 3 }

    public interface IArea
    {
        double Area();
    }

    public class Item : IArea
    {
        private readonly string label;
        public int Weight { get; set; }
        public Shape Kind;

        public Item(string label, int weight, Shape kind)
        {
            this.label = label;
            Weight = weight;
            Kind = kind;
        }

        public double Area()
        {
            switch (Kind)
            {
                case Shape.Circle: return 3.14159 * Weight * Weight;
                case Shape.Square: return Weight * Weight;
                default: return 0.5 * Weight * Weight;
            }
        }

        public override string ToString()
        {
            return label + ":" + Weight;
        }
    }

    internal static class Native
    {
        [DllImport("kernel32.dll")]
        public static extern uint GetTickCount();

        [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "MessageBoxW")]
        public static extern int ShowMessage(IntPtr owner, string text, string caption, uint type);
    }

    public static class Program
    {
        private static readonly string Endpoint = "https://example.com/api/v2/items";

        public static uint Fnv1a(string text)
        {
            uint hash = 2166136261;
            foreach (char c in text)
            {
                hash ^= c;
                hash *= 16777619;
            }
            return hash;
        }

        public static int Total(List<Item> items)
        {
            int total = 0;
            for (int i = 0; i < items.Count; i++)
            {
                if (items[i].Weight > 0)
                    total += items[i].Weight;
            }
            return total;
        }

        public static int Main(string[] args)
        {
            var items = new List<Item> { new Item("alpha", 10, Shape.Circle), new Item("beta", 32, Shape.Square) };
            var sb = new StringBuilder();
            foreach (var item in items)
                sb.Append(item).Append(' ').Append(item.Area().ToString("F1")).AppendLine();
            Console.WriteLine(sb.ToString());
            Console.WriteLine("total={0} hash={1:x8} ticks={2}", Total(items), Fnv1a(Endpoint), Native.GetTickCount() > 0);
            if (args.Length > 5)
                Native.ShowMessage(IntPtr.Zero, "never shown", "Rexa", 0);
            return 0;
        }
    }
}
