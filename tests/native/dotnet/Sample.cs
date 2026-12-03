// tests/test_vmpfuse.py's .NET sample: interfaces, generics, overloads, overrides, properties, events, delegates,
// nested types, enums, structs - every relation the runtime resolves by name. Its output must not change when its
// names are garbled (tests/tools/netgarble.py), its strings encrypted (netstrings) and both are undone by peel.
using System;
using System.Collections.Generic;
using System.Text;

namespace Demo.Inner
{
    public interface IShape { double Area(); string Describe(); }

    public enum Color { Red, Green, Blue }

    public struct Point
    {
        public int X, Y;
        public Point(int x, int y) { X = x; Y = y; }
        public int Dot(Point o) { return X * o.X + Y * o.Y; }
    }

    public delegate int Reducer(int acc, int v);

    public abstract class Shape : IShape
    {
        protected string label;
        public event EventHandler Changed;
        public string Label { get { return label; } set { label = value; if (Changed != null) Changed(this, EventArgs.Empty); } }
        public abstract double Area();
        public virtual string Describe() { return Label + ":" + Area().ToString("F2"); }
        public override string ToString() { return "Shape(" + Describe() + ")"; }
    }

    public class Rect : Shape
    {
        int w, h;
        public Rect(int w, int h) { this.w = w; this.h = h; label = "rect"; }
        public override double Area() { return w * h; }
        public int Scale(int k) { return w * h * k; }
        public double Scale(double k) { return w * h * k; }
    }

    public class Circle : Shape
    {
        double r;
        public Circle(double r) { this.r = r; label = "circle"; }
        public override double Area() { return 3.0 * r * r; }
        public override string Describe() { return "round " + base.Describe(); }
    }

    public class Box<T> where T : IShape
    {
        readonly List<T> items = new List<T>();
        public void Add(T item) { items.Add(item); }
        public double Total() { double t = 0; foreach (var i in items) t += i.Area(); return t; }
        public class Counter { public int Count; public void Hit() { Count++; } }
        public static U Pick<U>(U a, U b, bool first) { return first ? a : b; }
    }

    public static class Program
    {
        static int Fold(int[] values, Reducer f) { int acc = 0; foreach (var v in values) acc = f(acc, v); return acc; }

        static string Secret(int n)
        {
            var sb = new StringBuilder();
            sb.Append("key-");
            sb.Append(n * 7);
            sb.Append("-ok");
            return sb.ToString();
        }

        public static int Main(string[] args)
        {
            var box = new Box<Shape>();
            var r = new Rect(3, 4);
            int changes = 0;
            r.Changed += (s, e) => changes++;
            r.Label = "R";
            box.Add(r);
            box.Add(new Circle(2));
            var c = new Box<Shape>.Counter();
            c.Hit(); c.Hit();
            Console.WriteLine("total " + box.Total().ToString("F1"));
            Console.WriteLine(r.Describe() + " " + new Circle(1).Describe());
            Console.WriteLine(r.ToString());
            Console.WriteLine("scale " + r.Scale(2) + " " + r.Scale(0.5).ToString("F1"));
            Console.WriteLine("dot " + new Point(1, 2).Dot(new Point(3, 4)) + " color " + (int)Color.Blue);
            Console.WriteLine("fold " + Fold(new[] { 1, 2, 3, 4 }, (a, v) => a + v * v));
            Console.WriteLine("pick " + Box<Shape>.Pick("left", "right", false) + " count " + c.Count + " changes " + changes);
            Console.WriteLine(Secret(6) + " " + "plain text survives");
            return 0;
        }
    }
}
