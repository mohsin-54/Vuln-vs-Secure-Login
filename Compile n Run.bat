@echo off
javac -cp .;lib\mysql-connector-j-26.7.0.jar src\DBConfig.java src\LoginForm.java -d out
java -cp out;lib\mysql-connector-j-26.7.0.jar LoginForm
pause