using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using PermissionReset.Smb.Gui;
using Xunit;

namespace PermissionReset.Smb.Gui.Tests;

// 7.9.1: an inner scroll region hands the wheel to its parent at its end, and keeps it while it can scroll.
public class WheelChainingTests
{
    static (ScrollViewer Outer, ScrollViewer Inner) Rig(double innerContent)
    {
        WheelChaining.Register();
        var inner = new ScrollViewer { Height = 100, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Content = new Border { Height = innerContent } };
        var outer = new ScrollViewer
        {
            Height = 200, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Content = new StackPanel { Children = { inner, new Border { Height = 600 } } },
        };
        Sta.Layout(outer, 300, 200);
        return (outer, inner);
    }

    static void Wheel(ScrollViewer on, int delta) =>
        on.RaiseEvent(new MouseWheelEventArgs(Mouse.PrimaryDevice, Environment.TickCount, delta) { RoutedEvent = UIElement.PreviewMouseWheelEvent, Source = on });

    [Fact]
    public void AtTheEndOfTheInnerRegion_TheParentScrolls()
    {
        var (outer, inner) = Sta.Run(() =>
        {
            var (o, i) = Rig(150);
            i.ScrollToVerticalOffset(i.ScrollableHeight);
            Sta.Layout(o, 300, 200);
            Wheel(i, -120);
            Sta.Layout(o, 300, 200);
            return (o.VerticalOffset, i.VerticalOffset);
        });
        Assert.True(outer > 0, "the parent did not scroll");
        Assert.True(inner > 0);
    }

    [Fact]
    public void WhileTheInnerRegionCanScroll_ItKeepsTheWheel()
    {
        // The class handler leaves the event alone, so the inner ScrollViewer's own handler scrolls it; the parent gets nothing.
        var (outer, handled) = Sta.Run(() =>
        {
            var (o, i) = Rig(300);
            var args = new MouseWheelEventArgs(Mouse.PrimaryDevice, Environment.TickCount, -120) { RoutedEvent = UIElement.PreviewMouseWheelEvent, Source = i };
            i.RaiseEvent(args);
            Sta.Layout(o, 300, 200);
            return (o.VerticalOffset, args.Handled);
        });
        Assert.Equal(0, outer);
        Assert.False(handled);
    }

    [Fact]
    public void AnInnerRegionWithNothingToScroll_PassesTheWheelUp()
    {
        var outer = Sta.Run(() =>
        {
            var (o, i) = Rig(50);
            Wheel(i, -120);
            Sta.Layout(o, 300, 200);
            return o.VerticalOffset;
        });
        Assert.True(outer > 0);
    }

    [Fact]
    public void ScrollingUpAtTheTopOfTheInnerRegion_PassesTheWheelUp()
    {
        var outer = Sta.Run(() =>
        {
            var (o, i) = Rig(300);
            o.ScrollToVerticalOffset(150);
            Sta.Layout(o, 300, 200);
            Wheel(i, 120);
            Sta.Layout(o, 300, 200);
            return o.VerticalOffset;
        });
        Assert.True(outer < 150);
    }
}
