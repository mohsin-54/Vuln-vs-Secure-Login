# Vulnerable vs Secure Login (PoisonedQuery)

A Java Swing login form that demonstrates **SQL Injection** in action — and how to completely prevent it. The form toggles live between two modes so you can see the exact same login screen behave differently depending on how the backend query is written.

## What This Project Shows

- 🔴 **Vulnerable Mode** — uses `Statement` with string-concatenated SQL. User input is trusted directly, making the login bypassable through SQL Injection.
- 🟢 **Secure Mode** — uses `PreparedStatement` with parameterized queries. User input is always treated as plain data, making injection impossible.

Both modes connect to the same MySQL database and can be switched with a single button click — perfect for live demos.

## Tech Stack

- Java (AWT/Swing)
- MySQL
- JDBC (MySQL Connector/J)

## Project Structure

```
├── src/
│   ├── DBConfig.java      # Database connection settings
│   └── LoginForm2.java    # Main login form + auth logic
├── lib/
│   └── mysql-connector-j-*.jar
├── .gitignore
└── README.md
```

## Setup

### 1. Requirements
- JDK 17+
- MySQL Server + MySQL Workbench
- MySQL Connector/J (already included in `lib/`)

### 2. Create the Database
Run this in MySQL Workbench:

```sql
CREATE DATABASE projectdbs;
USE projectdbs;

CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    password VARCHAR(255),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO users (username, email, password) VALUES
('admin', 'admin@example.com', SHA2('admin123', 256));
```

### 3. Configure `DBConfig.java`
Update with **your own** MySQL credentials:

```java
public static final String DB_USER = "your_mysql_username";
public static final String DB_PASS = "your_mysql_password";
public static final String DB_URL =
    "jdbc:mysql://localhost:3306/projectdbs?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC";
```

### 4. Compile & Run

```
javac -cp .;lib\mysql-connector-j-*.jar src\DBConfig.java src\LoginForm2.java -d out
java -cp out;lib\mysql-connector-j-*.jar LoginForm2
```

*(On Mac/Linux replace `;` with `:` in the classpath)*

## Trying the SQL Injection (Vulnerable Mode only)

Enter this in the **Username or Email** field, with any text in Password:

```
' OR 1=1) #
```

To log in as a specific existing user without knowing their password:

```
admin') #
```

Switch to **Secure Mode** and try the same payloads — they will all correctly return **Access Denied**, since `PreparedStatement` treats them as plain text, not SQL.

## Why It Works

**Vulnerable query:**
```sql
SELECT * FROM users WHERE (username='<input>' OR email='<input>') AND password='<input>'
```
Input is pasted directly into the SQL string — anything the user types becomes part of the query logic.

**Secure query:**
```sql
SELECT * FROM users WHERE (username=? OR email=?) AND password=?
```
`?` placeholders are bound as data via `PreparedStatement.setString()` — never interpreted as SQL syntax.

## Disclaimer

Built for educational purposes to demonstrate a real, common web vulnerability (SQL Injection consistently ranks in the OWASP Top 10). Only test against databases you own or have permission to test.
