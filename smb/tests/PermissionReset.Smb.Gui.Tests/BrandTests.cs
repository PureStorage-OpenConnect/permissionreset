using System.IO;
using System.Reflection;
using System.Resources;
using System.Text.RegularExpressions;
using System.Windows.Media;

namespace PermissionReset.Smb.Gui.Tests;

// The brand rules of docs/plan-smb-gui.md section 12 and open question 15: Pure Sans embedded in the
// exe, no Segoe UI, no all-caps labels, no text under 14 px, and colors that keep their contrast.
public class BrandTests
{
    static string GuiSrc()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "PermissionResetSmb.Gui.sln")))
                return Path.Combine(d.FullName, "src", "PermissionReset.Smb.Gui");
        throw new DirectoryNotFoundException("PermissionResetSmb.Gui.sln not found above the test binaries");
    }

    static IEnumerable<string> Sources(params string[] ext) =>
        Directory.EnumerateFiles(GuiSrc(), "*", SearchOption.AllDirectories)
            .Where(f => ext.Any(f.EndsWith) && !f.Contains(@"obj\") && !f.Contains(@"bin\"));

    [Fact]
    public void PureSans_IsEmbeddedInTheExe_InFourWeights()
    {
        var asm = typeof(App).Assembly;
        using var res = asm.GetManifestResourceStream(asm.GetName().Name + ".g.resources")!;
        using var reader = new ResourceReader(res);
        var names = reader.Cast<System.Collections.DictionaryEntry>().Select(e => (string)e.Key).ToList();
        foreach (var w in new[] { "regular", "medium", "semibold", "bold" })
            Assert.Contains($"fonts/puresans-{w}.ttf", names);
    }

    [Fact]
    public void ThePureSansFiles_AreNamedPureSans_AndShipTheirLicense()
    {
        var fonts = Path.Combine(GuiSrc(), "Fonts");
        Assert.True(File.Exists(Path.Combine(fonts, "OFL.txt")));
        Assert.Contains("SIL OPEN FONT LICENSE", File.ReadAllText(Path.Combine(fonts, "OFL.txt")));
        foreach (var w in new[] { "Regular", "Medium", "SemiBold", "Bold" })
        {
            var g = new GlyphTypeface(new Uri(Path.Combine(fonts, $"PureSans-{w}.ttf")));
            Assert.Contains(g.Win32FamilyNames.Values, n => n.StartsWith("Pure Sans"));
        }
    }

    [Fact]
    public void NoSourceNamesSegoeUi() =>
        Assert.Empty(Sources(".xaml", ".cs").Where(f => File.ReadAllText(f).Contains("Segoe")).Select(Path.GetFileName));

    [Fact]
    public void NoTextIsUnder14Px()
    {
        var small = new Regex("""FontSize(=|" Value=)"(\d{1,2}(\.\d+)?)"?""");
        var hits = new List<string>();
        foreach (var f in Sources(".xaml"))
            foreach (Match m in small.Matches(File.ReadAllText(f)))
                if (double.Parse(m.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture) < 14) hits.Add($"{Path.GetFileName(f)}: {m.Value}");
        Assert.Empty(hits);
    }

    [Fact]
    public void NoLabelIsAllCaps()
    {
        var caps = new Regex("""(Text|Content)="([^"{]*)\b[A-Z]{4,}\b[^"]*"(?!.*SHA)""");
        var hits = new List<string>();
        foreach (var f in Sources(".xaml"))
            foreach (Match m in caps.Matches(File.ReadAllText(f)))
                if (!Regex.IsMatch(m.Value, "SHA-256|DACL|SACL|ALLOW|DENY|AUDIT|SDDL|STOP|CSV|SIDs?\b|CLI|ACL")) hits.Add($"{Path.GetFileName(f)}: {m.Value}");
        Assert.Empty(hits);
    }

    // WCAG 2.1 contrast of the token pairs the screens use for text.
    static Color C(string hex) => (Color)ColorConverter.ConvertFromString(hex);

    static double Lum(Color c)
    {
        static double L(byte v) { var s = v / 255.0; return s <= 0.03928 ? s / 12.92 : Math.Pow((s + 0.055) / 1.055, 2.4); }
        return 0.2126 * L(c.R) + 0.7152 * L(c.G) + 0.0722 * L(c.B);
    }

    static double Ratio(string fg, string bg)
    {
        var a = Lum(C(fg)); var b = Lum(C(bg));
        return (Math.Max(a, b) + 0.05) / (Math.Min(a, b) + 0.05);
    }

    static string Token(string key)
    {
        var xaml = File.ReadAllText(Path.Combine(GuiSrc(), "Theme", "Tokens.xaml"));
        var m = Regex.Match(xaml, $$"""x:Key="{{Regex.Escape(key)}}"[^>]*>(#[0-9A-Fa-f]{6})<""");
        if (!m.Success) m = Regex.Match(xaml, $$"""x:Key="{{Regex.Escape(key)}}" Color="(#[0-9A-Fa-f]{6})"/""");
        Assert.True(m.Success, $"token {key} not found");
        return m.Groups[1].Value;
    }

    [Theory]
    [InlineData("TextPrimaryColor", "SurfaceAppColor")]
    [InlineData("TextPrimaryColor", "SurfacePanelColor")]
    [InlineData("TextPrimaryColor", "SurfaceContentColor")]
    [InlineData("TextSecondaryColor", "SurfaceAppColor")]
    [InlineData("TextSecondaryColor", "SurfacePanelColor")]
    [InlineData("TextSecondaryColor", "SurfaceContentColor")]
    [InlineData("TextLabelColor", "SurfacePanelColor")]
    [InlineData("TextLabelColor", "SurfaceAppColor")]
    public void TextTokens_MeetAA_OnTheirSurfaces(string fg, string bg) =>
        Assert.True(Ratio(Token(fg), Token(bg)) >= 4.5, $"{fg} on {bg}: {Ratio(Token(fg), Token(bg)):0.00}");

    [Fact]
    public void WhiteOnTheAccentFill_MeetsAA() => Assert.True(Ratio("#FFFFFF", Token("AccentFillColor")) >= 4.5);

    [Theory]
    [InlineData("Ok.Back", "Ok.Text")]
    [InlineData("Muted.Back", "Muted.Text")]
    [InlineData("Stop.Back", "Stop.Text")]
    [InlineData("Warn.Back", "Warn.Text")]
    [InlineData("Error.Back", "Error.Text")]
    public void StatusPairs_MeetAA(string back, string text) =>
        Assert.True(Ratio(Token(text), Token(back)) >= 4.5, $"{text} on {back}");

    [Fact]
    public void InputBorders_AreVisibleAgainstTheirSurface() =>
        Assert.True(Ratio(Token("BorderStrongColor"), Token("SurfaceContentColor")) >= 3.0);
}

public class BrandFontFamilyTests
{
    // WPF groups the four files into one family only if their names say so. FontWeight="SemiBold" in
    // the XAML must find a real SemiBold face, not a synthesized one.
    [Fact]
    public void PureSans_HasARegularBoldFamily_AndOneFamilyEachForMediumAndSemiBold()
    {
        string fonts = "";
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null && fonts.Length == 0; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "PermissionResetSmb.Gui.sln")))
                fonts = Path.Combine(d.FullName, "src", "PermissionReset.Smb.Gui", "Fonts");
        var weights = System.Windows.Media.Fonts.GetTypefaces(new Uri(fonts + Path.DirectorySeparatorChar).AbsoluteUri + "#Pure Sans")
            .Select(t => t.Weight.ToOpenTypeWeight()).Distinct().Order().ToList();
        Assert.Equal([400, 700], weights.Where(w => w != 900));
        foreach (var fam in new[] { "Pure Sans SemiBold", "Pure Sans Medium" })
            Assert.NotEmpty(System.Windows.Media.Fonts.GetTypefaces(new Uri(fonts + Path.DirectorySeparatorChar).AbsoluteUri + "#" + fam));
    }
}

// The copy rules of plan 7.7: name the task and the control, never a screen position.
public class CopyRulesTests
{
    [Fact]
    public void NoVisibleTextPointsAtAScreenPosition()
    {
        var src = "";
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null && src.Length == 0; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "PermissionResetSmb.Gui.sln"))) src = Path.Combine(d.FullName, "src", "PermissionReset.Smb.Gui");
        var words = new Regex("bottom right|top right|bottom left|top left|on the right|on the left|left rail|right column|left column|pane [(]", RegexOptions.IgnoreCase);
        var hits = Directory.EnumerateFiles(src, "*", SearchOption.AllDirectories)
            .Where(f => (f.EndsWith(".cs") || f.EndsWith(".xaml")) && !f.Contains(@"obj\") && !f.Contains(@"bin\"))
            .SelectMany(f => File.ReadLines(f).Where(l => !l.TrimStart().StartsWith("//") && !l.TrimStart().StartsWith("<!--") && words.IsMatch(l)).Select(l => Path.GetFileName(f) + ": " + l.Trim()))
            .ToList();
        Assert.Empty(hits);
    }
}
