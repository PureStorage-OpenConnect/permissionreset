using PermissionReset.Smb.Gui.Services;

namespace PermissionReset.Smb.Gui.Tests;

public sealed class WindowFitTests
{
    // A work area from y=0 to y=1000.
    static (double Top, double Height) Grow(double top, double height, double deficit) => WindowFit.Grow(top, height, deficit, 0, 1000);

    [Fact]
    public void WhatFits_LeavesTheWindowAlone() => Assert.Equal((100.0, 600.0), Grow(100, 600, 0));

    [Fact]
    public void WhatDoesNotFit_GrowsDownByTheMissingHeight() => Assert.Equal((100.0, 750.0), Grow(100, 600, 150));

    [Fact]
    public void AtTheBottomOfTheScreen_TheWindowMovesUpToGrow() => Assert.Equal((250.0, 750.0), Grow(400, 600, 150));

    [Fact]
    public void PastTheWholeWorkArea_ItStopsAtTheDesktopBoundary_AndTheRestScrolls() => Assert.Equal((0.0, 1000.0), Grow(300, 600, 900));

    [Fact]
    public void ItNeverShrinksAWindow_OrMovesOneThatIsAlreadyAsBigAsTheScreen()
    {
        Assert.Equal((0.0, 1000.0), Grow(0, 1000, 200));
        Assert.Equal((-20.0, 1100.0), Grow(-20, 1100, 200));     // larger than the work area already: untouched
    }

    [Fact]
    public void ASmallDeficitFromRounding_IsIgnored() => Assert.Equal((100.0, 600.0), Grow(100, 600, 0.4));
}
