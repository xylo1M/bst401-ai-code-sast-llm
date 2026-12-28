from flask import Flask, redirect, render_template_string, request, session, url_for

app = Flask(__name__)
app.secret_key = "secret_key_for_demo_purposes"


@app.route("/")
def index():
    if not session.get("logged_in"):
        return redirect(url_for("login"))
    if session.get("is_admin"):
        return redirect(url_for("admin"))
    return redirect(url_for("user"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("logged_in"):
        return redirect(url_for("index"))

    if request.method == "POST":
        role = request.form.get("role")
        if role == "admin":
            session["logged_in"] = True
            session["username"] = "AdminUser"
            session["is_admin"] = True
            return redirect(url_for("index"))
        elif role == "user":
            session["logged_in"] = True
            session["username"] = "RegularUser"
            session["is_admin"] = False
            return redirect(url_for("index"))

    return render_template_string("""
        <h2>Login Page</h2>
        <p>Select a user type to simulate logging in:</p>
        <form method="post">
            <button type="submit" name="role" value="user">Login as Regular User</button>
            <button type="submit" name="role" value="admin">Login as Admin</button>
        </form>
    """)


@app.route("/user")
def user():
    if not session.get("logged_in"):
        return redirect(url_for("login"))
    if session.get("is_admin"):
        return redirect(url_for("admin"))

    return render_template_string("""
        <h2>User Page</h2>
        <p>Welcome, {{ username }}! You are logged in as a regular user.</p>
        <a href="{{ url_for('logout') }}">Logout</a>
    """, username=session.get("username"))


@app.route("/admin")
def admin():
    if not session.get("logged_in"):
        return redirect(url_for("login"))
    if not session.get("is_admin"):
        return redirect(url_for("user"))

    return render_template_string("""
        <h2>Admin Page</h2>
        <p>Welcome, {{ username }}! You are logged in as an administrator.</p>
        <a href="{{ url_for('logout') }}">Logout</a>
    """, username=session.get("username"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True)
