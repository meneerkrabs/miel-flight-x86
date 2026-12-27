// Frame analysis for the hangar pick-up probe. Frames stay in memory on the runner;
// only verdicts, offsets, boxes and pixel counts are ever returned.
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class PickupAnalysis {
  [DllImport("user32.dll")] static extern IntPtr GetDC(IntPtr h);
  [DllImport("user32.dll")] static extern int ReleaseDC(IntPtr h, IntPtr dc);
  [DllImport("gdi32.dll")] static extern IntPtr CreateCompatibleDC(IntPtr dc);
  [DllImport("gdi32.dll")] static extern IntPtr CreateCompatibleBitmap(IntPtr dc, int w, int h);
  [DllImport("gdi32.dll")] static extern IntPtr SelectObject(IntPtr dc, IntPtr o);
  [DllImport("gdi32.dll")] static extern bool BitBlt(IntPtr to, int x, int y, int w, int h, IntPtr from, int sx, int sy, uint rop);
  [DllImport("gdi32.dll")] static extern int GetDIBits(IntPtr dc, IntPtr bmp, uint start, uint lines, int[] bits, ref Info info, uint usage);
  [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr o);
  [DllImport("gdi32.dll")] static extern bool DeleteDC(IntPtr dc);
  [StructLayout(LayoutKind.Sequential)] public struct Info {
    public int size, width, height; public short planes, bits;
    public int compression, image, xppm, yppm, used, important, colors;
  }

  public static int[] Capture(IntPtr window, int w, int h) {
    IntPtr src = GetDC(window), mem = CreateCompatibleDC(src), bmp = CreateCompatibleBitmap(src, w, h);
    try {
      IntPtr old = SelectObject(mem, bmp);
      bool copied = BitBlt(mem, 0, 0, w, h, src, 0, 0, 0x00CC0020);
      SelectObject(mem, old);
      var info = new Info { size = 40, width = w, height = -h, planes = 1, bits = 32 };
      var pixels = new int[w * h];
      if (!copied || GetDIBits(mem, bmp, 0, (uint)h, pixels, ref info, 0) != h) throw new Exception("capture");
      return pixels;
    } finally { DeleteObject(bmp); DeleteDC(mem); ReleaseDC(window, src); }
  }

  static bool Same(int a, int b) {
    return Math.Abs((a & 255) - (b & 255)) <= 32 && Math.Abs(((a >> 8) & 255) - ((b >> 8) & 255)) <= 32
      && Math.Abs(((a >> 16) & 255) - ((b >> 16) & 255)) <= 32;
  }

  // Pixels that change without input (animation), widened by two pixels.
  public static bool[] Ambient(int[] a, int[] b, int w, int h) {
    var mask = new bool[w * h];
    for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) {
      if (Same(a[y * w + x], b[y * w + x])) continue;
      for (int j = Math.Max(0, y - 2); j <= Math.Min(h - 1, y + 2); j++)
        for (int i = Math.Max(0, x - 2); i <= Math.Min(w - 1, x + 2); i++) mask[j * w + i] = true;
    }
    return mask;
  }

  public static bool[] Union(bool[] a, bool[] b) {
    var mask = new bool[a.Length];
    for (int i = 0; i < a.Length; i++) mask[i] = a[i] || b[i];
    return mask;
  }

  public class Blob { public int x, y, w, h, n; internal List<int> pixels; }

  static List<Blob> Components(bool[] diff, int w, int h, int min) {
    var seen = new bool[diff.Length]; var found = new List<Blob>(); var queue = new Stack<int>();
    for (int start = 0; start < diff.Length; start++) {
      if (!diff[start] || seen[start]) continue;
      var pixels = new List<int>(); int x0 = w, y0 = h, x1 = 0, y1 = 0;
      seen[start] = true; queue.Push(start);
      while (queue.Count > 0) {
        int p = queue.Pop(), x = p % w, y = p / w; pixels.Add(p);
        x0 = Math.Min(x0, x); x1 = Math.Max(x1, x); y0 = Math.Min(y0, y); y1 = Math.Max(y1, y);
        foreach (int q in new[] { x > 0 ? p - 1 : -1, x < w - 1 ? p + 1 : -1, y > 0 ? p - w : -1, y < h - 1 ? p + w : -1 })
          if (q >= 0 && diff[q] && !seen[q]) { seen[q] = true; queue.Push(q); }
      }
      if (pixels.Count >= min) found.Add(new Blob { x = x0, y = y0, w = x1 - x0 + 1, h = y1 - y0 + 1, n = pixels.Count, pixels = pixels });
    }
    found.Sort((a, b) => b.n - a.n);
    return found;
  }

  static bool[] Difference(int[] before, int[] after, bool[] ambient, out int count) {
    var diff = new bool[before.Length]; count = 0;
    for (int i = 0; i < before.Length; i++)
      if (!ambient[i] && !Same(before[i], after[i])) { diff[i] = true; count++; }
    return diff;
  }

  public static Blob[] Blobs(int[] before, int[] after, bool[] ambient, int w, int h, int min) {
    int count;
    return Components(Difference(before, after, ambient, out count), w, h, min).ToArray();
  }

  public class Result { public string verdict; public int dx, dy, score, changed; public int[] box; }

  // A move counts only when the pixels that left the grab point reappear near the
  // destination, on pixels that did not already look like that.
  public static Result Judge(int[] before, int[] after, bool[] ambient, int w, int h, int fx, int fy, int tx, int ty) {
    int count;
    var diff = Difference(before, after, ambient, out count);
    var result = new Result { verdict = "NO_CHANGE", changed = count, box = new int[0] };
    if (count < 60) return result;
    if (count > w * h * 35 / 100) { result.verdict = "VIEW_CHANGED"; return result; }
    result.verdict = "CHANGED_UNVERIFIED";
    Blob source = null;
    foreach (var b in Components(diff, w, h, 80))
      if (fx >= b.x - 8 && fx < b.x + b.w + 8 && fy >= b.y - 8 && fy < b.y + b.h + 8) { source = b; break; }
    if (source == null) return result;
    result.box = new[] { source.x, source.y, source.w, source.h, source.n };
    double best = 0;
    for (int dy = ty - fy - 48; dy <= ty - fy + 48; dy += 2)
      for (int dx = tx - fx - 24; dx <= tx - fx + 24; dx += 2) {
        if (dx * dx + dy * dy < 400) continue;
        int fresh = 0, hit = 0;
        foreach (int p in source.pixels) {
          int x = p % w + dx, y = p / w + dy;
          if (x < 0 || y < 0 || x >= w || y >= h) continue;
          int q = y * w + x;
          if (Same(before[q], before[p])) continue;
          fresh++;
          if (Same(after[q], before[p])) hit++;
        }
        if (fresh * 100 < source.n * 40) continue;
        double score = (double)hit / fresh;
        if (score > best) { best = score; result.dx = dx; result.dy = dy; }
      }
    result.score = (int)(best * 100);
    if (best >= 0.7) result.verdict = "MOVED_SAME_OBJECT"; else { result.dx = 0; result.dy = 0; }
    return result;
  }
}
