import java.awt.*;
import java.awt.event.*;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.*;

public class LoginForm extends Frame {
    private boolean vulnerable = true;

    private final TextField usernameOrEmail = new TextField();
    private final TextField password        = new TextField();
    private final Label     modeLabel       = new Label("", Label.CENTER);
    private final Label     statusLabel     = new Label(" ", Label.CENTER);

    public LoginForm() {
        setTitle("User Login Page");
        setSize(520, 480);
        setResizable(false);
        setLocationRelativeTo(null);
        setLayout(null);
        setBackground(new Color(80, 0, 160));

        // ── Title ──────────────────────────────────────────────────────────
        Label title = new Label("Login", Label.CENTER);
        title.setFont(new Font("Arial", Font.BOLD, 28));
        title.setForeground(Color.WHITE);
        title.setBounds(120, 25, 280, 40);
        add(title);

        // ── Mode label (VULNERABLE / SECURE) ───────────────────────────────
        modeLabel.setFont(new Font("Arial", Font.BOLD, 13));
        modeLabel.setBounds(100, 68, 300, 25);
        add(modeLabel);

        // ── Username OR Email label + field ────────────────────────────────
        Label userLabel = new Label("Username or Email");
        userLabel.setFont(new Font("Arial", Font.PLAIN, 12));
        userLabel.setForeground(new Color(200, 200, 255));
        userLabel.setBounds(100, 100, 200, 18);
        add(userLabel);

        usernameOrEmail.setFont(new Font("Arial", Font.PLAIN, 14));
        usernameOrEmail.setBackground(new Color(100, 50, 180));
        usernameOrEmail.setForeground(Color.WHITE);
        usernameOrEmail.setBounds(100, 120, 300, 35);
        add(usernameOrEmail);

        // ── Password label + field ─────────────────────────────────────────
        Label passLabel = new Label("Password");
        passLabel.setFont(new Font("Arial", Font.PLAIN, 12));
        passLabel.setForeground(new Color(200, 200, 255));
        passLabel.setBounds(100, 162, 200, 18);
        add(passLabel);

        password.setFont(new Font("Arial", Font.PLAIN, 14));
        password.setBackground(new Color(100, 50, 180));
        password.setForeground(Color.WHITE);
        password.setEchoChar('*');
        password.setBounds(100, 182, 300, 35);
        add(password);

        // ── Buttons ────────────────────────────────────────────────────────
        Button toggleBtn = new Button("Switch to Secure Mode");
        toggleBtn.setFont(new Font("Arial", Font.BOLD, 12));
        toggleBtn.setBounds(100, 232, 190, 35);
        add(toggleBtn);

        Button clearBtn = new Button("Clear");
        clearBtn.setFont(new Font("Arial", Font.BOLD, 12));
        clearBtn.setBounds(310, 232, 90, 35);
        add(clearBtn);

        Button loginBtn = new Button("Login");
        loginBtn.setFont(new Font("Arial", Font.BOLD, 16));
        loginBtn.setBackground(Color.WHITE);
        loginBtn.setForeground(new Color(80, 0, 160));
        loginBtn.setBounds(100, 282, 300, 42);
        add(loginBtn);

        // ── Status label ───────────────────────────────────────────────────
        statusLabel.setFont(new Font("Arial", Font.BOLD, 12));
        statusLabel.setForeground(Color.WHITE);
        statusLabel.setBounds(60, 338, 400, 25);
        add(statusLabel);


        // ── Event listeners ────────────────────────────────────────────────
        toggleBtn.addActionListener(e -> {
            vulnerable = !vulnerable;
            refreshMode(toggleBtn);
            statusLabel.setText(" ");
        });

        clearBtn.addActionListener(e -> {
            usernameOrEmail.setText("");
            password.setText("");
            statusLabel.setText(" ");
        });

        loginBtn.addActionListener(e -> doLogin());

        // Allow pressing Enter in the password field to trigger login
        password.addKeyListener(new KeyAdapter() {
            @Override
            public void keyPressed(KeyEvent e) {
                if (e.getKeyCode() == KeyEvent.VK_ENTER) doLogin();
            }
        });

        addWindowListener(new WindowAdapter() {
            public void windowClosing(WindowEvent e) {
                dispose();
                System.exit(0);
            }
        });

        refreshMode(toggleBtn);
        setVisible(true);
    }

    // ── Update button labels and mode color ────────────────────────────────
    private void refreshMode(Button toggleBtn) {
        if (vulnerable) {
            modeLabel.setText("VULNERABLE QUERY");
            modeLabel.setForeground(Color.RED);
            toggleBtn.setLabel("Switch to Secure Mode");
            toggleBtn.setForeground(new Color(0, 200, 100));
        } else {
            modeLabel.setText("SECURE QUERY");
            modeLabel.setForeground(new Color(0, 220, 120));
            toggleBtn.setLabel("Switch to Vulnerable Mode");
            toggleBtn.setForeground(Color.RED);
        }
    }

    // ── SHA-256 hash helper (matches MySQL's SHA2(...,256)) ────────────────
    private String sha256(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] bytes = md.digest(input.getBytes());
            StringBuilder sb = new StringBuilder();
            for (byte b : bytes)
                sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    // ── Perform login ──────────────────────────────────────────────────────
    private void doLogin() {
        String u = usernameOrEmail.getText().trim();
        String p = password.getText();

        if (u.isEmpty() || p.isEmpty()) {
            statusLabel.setForeground(Color.YELLOW);
            statusLabel.setText("Please enter username/email and password.");
            return;
        }

        // Hash the plain-text password before comparing against the database.
        // MySQL stored it with SHA2('...', 256) so Java must do the same.
        String hashedPassword = sha256(p);

        try (Connection c = DriverManager.getConnection(
                DBConfig.DB_URL, DBConfig.DB_USER, DBConfig.DB_PASS)) {

            boolean ok = authenticate(c, u, hashedPassword);
            if (ok) {
                statusLabel.setForeground(new Color(120, 255, 120));
                statusLabel.setText("Access Granted!");
            } else {
                statusLabel.setForeground(new Color(255, 160, 160));
                statusLabel.setText("Access Denied!");
            }
        } catch (SQLException ex) {
            statusLabel.setForeground(new Color(255, 210, 210));
            statusLabel.setText("Error: " + ex.getMessage());
        }
    }

    // ── Core authentication logic ──────────────────────────────────────────
    private boolean authenticate(Connection c, String u, String p) throws SQLException {

        if (vulnerable) {
            /*
             * VULNERABLE MODE
             * The user input is pasted directly into the SQL string.
             * Entering:  ' OR '1'='1  bypasses the password check entirely.
             * This demonstrates a classic SQL Injection attack.
             */
            String sql = "SELECT * FROM users "
                        + "WHERE (username='" + u + "' OR email='" + u + "') "
                        + "AND password='" + p + "'";

            try (Statement st = c.createStatement();
                ResultSet rs = st.executeQuery(sql)) {
                return rs.next();
            }

        } else {
            /*
             * SECURE MODE
             * PreparedStatement treats ? placeholders as data, never as SQL.
             * SQL Injection is impossible regardless of what the user types.
             *
             * Note: u is passed twice — once for username, once for email —
             * so the user can log in with either.
             */
            String sql = "SELECT * FROM users "
                        + "WHERE (username=? OR email=?) "
                        + "AND password=?";

            try (PreparedStatement ps = c.prepareStatement(sql)) {
                ps.setString(1, u);   // match against username column
                ps.setString(2, u);   // match against email column
                ps.setString(3, p);   // password must also match
                try (ResultSet rs = ps.executeQuery()) {
                    return rs.next();
                }
            }
        }
    }

    public static void main(String[] args) {
        new LoginForm();
    }
}
