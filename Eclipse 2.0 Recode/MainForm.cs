using System.Drawing.Drawing2D;

namespace Eclipse_2._0_Recode;

public sealed class MainForm : Form
{
    private const int CornerRadius = 5;
    private readonly Panel _topPanel;
    private readonly Label _titleLabel;
    private readonly Label[] _tabLabels;
    private string _activeTab = "Main";
    private Point _dragStart;

    public MainForm()
    {
        Text = string.Empty;
        ClientSize = new Size(532, 552);
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.None;
        BackColor = Color.FromArgb(0x45, 0x46, 0x44);
        ForeColor = Color.White;
        DoubleBuffered = true;

        _topPanel = new RoundedTopPanel
        {
            Size = new Size(532, 37),
            Location = Point.Empty,
            BackColor = Color.FromArgb(0x57, 0x5B, 0x55)
        };

        _titleLabel = new Label
        {
            AutoSize = true,
            Location = new Point(12, 6),
            Text = "Eclipse-Protector V2",
            Font = new Font("Josefin Sans", 14F, FontStyle.Regular, GraphicsUnit.Point),
            ForeColor = Color.White,
            BackColor = Color.Transparent
        };

        _tabLabels = new[]
        {
            CreateTabLabel("Main", new Point(318, 10)),
            CreateTabLabel("IAT", new Point(374, 10)),
            CreateTabLabel("Messages", new Point(421, 10))
        };

        _topPanel.Controls.Add(_titleLabel);
        _topPanel.Controls.AddRange(_tabLabels);
        Controls.Add(_topPanel);
        RegisterDrag(this);
        RegisterDrag(_topPanel);
        RegisterDrag(_titleLabel);
        ApplyTabColors();
        ApplyRoundedCorners();
    }

    protected override void OnSizeChanged(EventArgs e)
    {
        base.OnSizeChanged(e);
        ApplyRoundedCorners();
    }

    private void ApplyRoundedCorners()
    {
        using var path = new GraphicsPath();
        var bounds = new Rectangle(0, 0, Width, Height);
        var diameter = CornerRadius * 2;

        path.AddArc(bounds.Left, bounds.Top, diameter, diameter, 180, 90);
        path.AddArc(bounds.Right - diameter, bounds.Top, diameter, diameter, 270, 90);
        path.AddArc(bounds.Right - diameter, bounds.Bottom - diameter, diameter, diameter, 0, 90);
        path.AddArc(bounds.Left, bounds.Bottom - diameter, diameter, diameter, 90, 90);
        path.CloseFigure();

        Region?.Dispose();
        Region = new Region(path);
    }

    private Label CreateTabLabel(string text, Point location)
    {
        var label = new Label
        {
            AutoSize = true,
            Location = location,
            Text = text,
            Font = new Font("Josefin Sans", 10F, FontStyle.Regular, GraphicsUnit.Point),
            ForeColor = Color.Gray,
            BackColor = Color.Transparent
        };

        label.Click += (_, _) =>
        {
            _activeTab = text;
            ApplyTabColors();
        };

        return label;
    }

    private void ApplyTabColors()
    {
        foreach (var tabLabel in _tabLabels)
        {
            tabLabel.ForeColor = tabLabel.Text == _activeTab ? Color.White : Color.Gray;
        }
    }

    private void RegisterDrag(Control control)
    {
        control.MouseDown += (_, e) =>
        {
            if (e.Button == MouseButtons.Left)
            {
                _dragStart = e.Location;
            }
        };

        control.MouseMove += (_, e) =>
        {
            if (e.Button == MouseButtons.Left)
            {
                Left += e.X - _dragStart.X;
                Top += e.Y - _dragStart.Y;
            }
        };
    }

    private sealed class RoundedTopPanel : Panel
    {
        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);

            using var path = new GraphicsPath();
            var bounds = new Rectangle(0, 0, Width, Height);
            var diameter = CornerRadius * 2;

            path.AddArc(bounds.Left, bounds.Top, diameter, diameter, 180, 90);
            path.AddArc(bounds.Right - diameter, bounds.Top, diameter, diameter, 270, 90);
            path.AddLine(bounds.Right, bounds.Bottom, bounds.Left, bounds.Bottom);
            path.CloseFigure();

            Region?.Dispose();
            Region = new Region(path);
        }
    }
}
