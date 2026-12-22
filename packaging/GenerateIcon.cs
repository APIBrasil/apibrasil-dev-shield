using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;

namespace DevShield
{
    internal static class GenerateIcon
    {
        [STAThread]
        private static void Main(string[] args)
        {
            using (var image = new Bitmap(args[0]))
            using (var output = new BinaryWriter(File.Create(args[1])))
            {
                int[] sizes = { 16, 24, 32, 48, 64, 128 };
                var frames = new byte[sizes.Length][];
                output.Write((short)0);
                output.Write((short)1);
                output.Write((short)sizes.Length);
                int offset = 6 + 16 * sizes.Length;
                for (int index = 0; index < sizes.Length; index++)
                {
                    int size = sizes[index];
                    using (var scaled = new Bitmap(size, size))
                    using (var bytes = new MemoryStream())
                    {
                        using (var graphics = Graphics.FromImage(scaled))
                        {
                            graphics.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
                            graphics.PixelOffsetMode = System.Drawing.Drawing2D.PixelOffsetMode.HighQuality;
                            var height = size * image.Height / image.Width;
                            graphics.DrawImage(image, 0, (size - height) / 2, size, height);
                        }
                        scaled.Save(bytes, ImageFormat.Png);
                        frames[index] = bytes.ToArray();
                    }
                    output.Write((byte)size);
                    output.Write((byte)size);
                    output.Write((short)0);
                    output.Write((short)1);
                    output.Write((short)32);
                    output.Write(frames[index].Length);
                    output.Write(offset);
                    offset += frames[index].Length;
                }
                foreach (var bytes in frames) output.Write(bytes);
            }
        }
    }
}
