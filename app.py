from __future__ import annotations

import hmac
import os
import secrets
import sqlite3
from datetime import date, datetime
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


ROOT = Path(__file__).resolve().parent
INSTANCE_DIR = ROOT / "instance"
BACKUP_DIR = ROOT / "backups"
DATABASE = INSTANCE_DIR / "inventory.sqlite3"

# Справочные значения приложения
ROLE_LABELS = {
    "admin": "Администратор",
    "operator": "Специалист по учёту",
    "manager": "Руководитель",
}
STATUS_CODES = ("available", "issued", "repair", "retired")
STATUS_LABELS = {
    "available": "В наличии",
    "issued": "Выдано",
    "repair": "На ремонте",
    "retired": "Списано",
}
OPERATION_LABELS = {
    "registration": "Регистрация",
    "issue": "Выдача",
    "return": "Возврат",
    "move": "Перемещение",
    "status": "Изменение состояния",
}

_database_ready = False


# Настройка приложения и базы данных
def load_secret_key() -> str:
    supplied = os.environ.get("INVENTORY_SECRET_KEY")
    if supplied:
        return supplied
    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    key_file = INSTANCE_DIR / ".secret_key"
    if not key_file.exists():
        key_file.write_text(secrets.token_hex(32), encoding="utf-8")
    return key_file.read_text(encoding="utf-8").strip()


app = Flask(__name__)
app.config["SECRET_KEY"] = load_secret_key()
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024


def connect_db() -> sqlite3.Connection:
    connection = sqlite3.connect(DATABASE, timeout=15)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA journal_mode = WAL")
    return connection


def init_db() -> None:
    global _database_ready
    if _database_ready:
        return
    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    with connect_db() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS roles (
                id INTEGER PRIMARY KEY,
                code TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS categories (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL UNIQUE
            );
            CREATE TABLE IF NOT EXISTS statuses (
                id INTEGER PRIMARY KEY,
                code TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS locations (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                note TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS employees (
                id INTEGER PRIMARY KEY,
                full_name TEXT NOT NULL,
                department TEXT NOT NULL DEFAULT '',
                UNIQUE(full_name, department)
            );
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                full_name TEXT NOT NULL,
                role_id INTEGER NOT NULL REFERENCES roles(id),
                active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS equipment (
                id INTEGER PRIMARY KEY,
                inventory_number TEXT NOT NULL UNIQUE COLLATE NOCASE,
                serial_number TEXT NOT NULL DEFAULT '',
                name TEXT NOT NULL,
                category_id INTEGER NOT NULL REFERENCES categories(id),
                model TEXT NOT NULL DEFAULT '',
                manufacturer TEXT NOT NULL DEFAULT '',
                received_date TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                status_id INTEGER NOT NULL REFERENCES statuses(id),
                current_location_id INTEGER REFERENCES locations(id),
                current_employee_id INTEGER REFERENCES employees(id),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS operations (
                id INTEGER PRIMARY KEY,
                equipment_id INTEGER NOT NULL REFERENCES equipment(id),
                operation_type TEXT NOT NULL,
                operation_date TEXT NOT NULL,
                registered_by_user_id INTEGER NOT NULL REFERENCES users(id),
                from_location_id INTEGER REFERENCES locations(id),
                to_location_id INTEGER REFERENCES locations(id),
                from_employee_id INTEGER REFERENCES employees(id),
                to_employee_id INTEGER REFERENCES employees(id),
                from_status_id INTEGER REFERENCES statuses(id),
                to_status_id INTEGER REFERENCES statuses(id),
                note TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_equipment_name ON equipment(name);
            CREATE INDEX IF NOT EXISTS idx_equipment_status ON equipment(status_id);
            CREATE INDEX IF NOT EXISTS idx_equipment_category ON equipment(category_id);
            CREATE INDEX IF NOT EXISTS idx_operations_date ON operations(operation_date);
            CREATE INDEX IF NOT EXISTS idx_operations_equipment ON operations(equipment_id);
            """
        )
        for code, label in ROLE_LABELS.items():
            db.execute(
                "INSERT OR IGNORE INTO roles(code, name) VALUES (?, ?)",
                (code, label),
            )
        for code, label in STATUS_LABELS.items():
            db.execute(
                "INSERT OR IGNORE INTO statuses(code, name) VALUES (?, ?)",
                (code, label),
            )
    _database_ready = True


def create_backup() -> Path | None:
    if not DATABASE.exists():
        return None
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    filename = f"inventory-{datetime.now():%Y%m%d-%H%M%S}.sqlite3"
    target = BACKUP_DIR / filename
    source_db = sqlite3.connect(DATABASE)
    target_db = sqlite3.connect(target)
    try:
        source_db.backup(target_db)
    finally:
        target_db.close()
        source_db.close()
    backups = sorted(BACKUP_DIR.glob("inventory-*.sqlite3"), key=lambda p: p.stat().st_mtime)
    for old in backups[:-30]:
        old.unlink(missing_ok=True)
    return target


# Контекст запроса, сессия и общие проверки доступа
def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect_db()
    return g.db


def csrf_value() -> str:
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf"] = token
    return token


@app.before_request
def prepare_request() -> None:
    init_db()
    g.user = None
    user_id = session.get("user_id")
    if user_id:
        g.user = get_db().execute(
            """
            SELECT u.*, r.code AS role_code, r.name AS role_name
            FROM users u JOIN roles r ON r.id = u.role_id
            WHERE u.id = ? AND u.active = 1
            """,
            (user_id,),
        ).fetchone()
        if g.user is None:
            session.clear()
    if request.method == "POST":
        submitted = request.form.get("csrf_token", "")
        if not submitted or not hmac.compare_digest(submitted, csrf_value()):
            abort(400, description="Форма устарела. Обновите страницу и повторите действие.")


@app.teardown_appcontext
def close_db(_error: BaseException | None = None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.context_processor
def common_template_data() -> dict:
    return {
        "current_user": getattr(g, "user", None),
        "csrf_token": csrf_value,
        "role_labels": ROLE_LABELS,
        "status_labels": STATUS_LABELS,
        "operation_labels": OPERATION_LABELS,
        "today": date.today().isoformat(),
    }


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def roles_required(*allowed_roles: str):
    def decorate(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if g.user["role_code"] not in allowed_roles:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorate


# Работа со справочниками и карточками оборудования
def lookup_rows(table: str) -> list[sqlite3.Row]:
    allowed = {"categories", "locations", "employees", "statuses", "roles"}
    if table not in allowed:
        raise ValueError("Unsupported lookup table")
    return get_db().execute(f"SELECT * FROM {table} ORDER BY name").fetchall()


def get_equipment(equipment_id: int) -> sqlite3.Row:
    row = get_db().execute(
        """
        SELECT e.*, c.name AS category_name, s.code AS status_code,
               s.name AS status_name, l.name AS location_name,
               p.full_name AS employee_name, p.department AS employee_department
        FROM equipment e
        JOIN categories c ON c.id = e.category_id
        JOIN statuses s ON s.id = e.status_id
        LEFT JOIN locations l ON l.id = e.current_location_id
        LEFT JOIN employees p ON p.id = e.current_employee_id
        WHERE e.id = ?
        """,
        (equipment_id,),
    ).fetchone()
    if row is None:
        abort(404)
    return row


def equipment_form_data() -> dict:
    return {
        "categories": lookup_rows("categories"),
        "locations": lookup_rows("locations"),
        "employees": get_db().execute(
            "SELECT * FROM employees ORDER BY full_name"
        ).fetchall(),
    }


def validate_equipment_form(form, existing_id: int | None = None) -> tuple[dict | None, str | None]:
    data = {
        "inventory_number": form.get("inventory_number", "").strip(),
        "serial_number": form.get("serial_number", "").strip(),
        "name": form.get("name", "").strip(),
        "category_id": form.get("category_id", "").strip(),
        "model": form.get("model", "").strip(),
        "manufacturer": form.get("manufacturer", "").strip(),
        "received_date": form.get("received_date", "").strip(),
        "notes": form.get("notes", "").strip(),
        "location_id": form.get("location_id", "").strip(),
    }
    if not data["inventory_number"] or not data["name"] or not data["category_id"]:
        return None, "Заполните инвентарный номер, наименование и категорию."
    if len(data["inventory_number"]) > 60 or len(data["name"]) > 120:
        return None, "Слишком длинное значение в одном из обязательных полей."
    if data["received_date"]:
        try:
            datetime.strptime(data["received_date"], "%Y-%m-%d")
        except ValueError:
            return None, "Укажите дату поступления в корректном формате."
    if not data["category_id"].isdigit():
        return None, "Выберите категорию из списка."
    if data["location_id"] and not data["location_id"].isdigit():
        return None, "Выберите место хранения из списка."
    db = get_db()
    duplicate = db.execute(
        "SELECT id FROM equipment WHERE inventory_number = ? COLLATE NOCASE AND id != ?",
        (data["inventory_number"], existing_id or 0),
    ).fetchone()
    if duplicate:
        return None, "Такой инвентарный номер уже используется."
    category = db.execute(
        "SELECT id FROM categories WHERE id = ?", (int(data["category_id"]),)
    ).fetchone()
    if not category:
        return None, "Выбранная категория не найдена."
    location_id = int(data["location_id"]) if data["location_id"] else None
    if location_id and not db.execute(
        "SELECT id FROM locations WHERE id = ?", (location_id,)
    ).fetchone():
        return None, "Выбранное место хранения не найдено."
    data["category_id"] = int(data["category_id"])
    data["location_id"] = location_id
    return data, None


# Первый запуск и авторизация
@app.route("/setup", methods=["GET", "POST"])
def setup():
    db = get_db()
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0:
        return redirect(url_for("login"))
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if not full_name or not username:
            flash("Укажите имя администратора и логин.", "danger")
        elif len(password) < 10:
            flash("Пароль должен содержать не менее 10 символов.", "danger")
        elif password != confirm:
            flash("Пароли не совпадают.", "danger")
        else:
            admin_role = db.execute("SELECT id FROM roles WHERE code = 'admin'").fetchone()
            db.execute(
                """INSERT INTO users(username, password_hash, full_name, role_id, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (
                    username,
                    generate_password_hash(password),
                    full_name,
                    admin_role["id"],
                    datetime.now().isoformat(timespec="seconds"),
                ),
            )
            db.commit()
            flash("Учётная запись администратора создана. Теперь войдите в приложение.", "success")
            return redirect(url_for("login"))
    return render_template("setup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    db = get_db()
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        return redirect(url_for("setup"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = db.execute(
            """
            SELECT u.*, r.code AS role_code
            FROM users u JOIN roles r ON r.id = u.role_id
            WHERE u.username = ? COLLATE NOCASE AND u.active = 1
            """,
            (username,),
        ).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            csrf_value()
            next_path = request.args.get("next", "")
            if not next_path.startswith("/") or next_path.startswith("//"):
                next_path = url_for("dashboard")
            return redirect(next_path)
        flash("Не удалось войти. Проверьте логин и пароль.", "danger")
    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    session.clear()
    flash("Вы вышли из системы.", "info")
    return redirect(url_for("login"))


# Главная панель и каталог оборудования
@app.route("/")
@login_required
def dashboard():
    db = get_db()
    counts = {
        "all": db.execute("SELECT COUNT(*) FROM equipment").fetchone()[0],
        "available": db.execute(
            """SELECT COUNT(*) FROM equipment e JOIN statuses s ON s.id = e.status_id
               WHERE s.code = 'available'"""
        ).fetchone()[0],
        "issued": db.execute(
            """SELECT COUNT(*) FROM equipment e JOIN statuses s ON s.id = e.status_id
               WHERE s.code = 'issued'"""
        ).fetchone()[0],
        "repair": db.execute(
            """SELECT COUNT(*) FROM equipment e JOIN statuses s ON s.id = e.status_id
               WHERE s.code = 'repair'"""
        ).fetchone()[0],
    }
    recent = db.execute(
        """
        SELECT o.*, e.inventory_number, e.name AS equipment_name,
               u.full_name AS operator_name
        FROM operations o
        JOIN equipment e ON e.id = o.equipment_id
        JOIN users u ON u.id = o.registered_by_user_id
        ORDER BY o.operation_date DESC, o.id DESC LIMIT 8
        """
    ).fetchall()
    return render_template("dashboard.html", counts=counts, recent=recent)


@app.route("/equipment")
@login_required
def equipment_list():
    db = get_db()
    q = request.args.get("q", "").strip()
    category_id = request.args.get("category", "").strip()
    status_code = request.args.get("status", "").strip()
    location_id = request.args.get("location", "").strip()
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 30
    clauses: list[str] = []
    params: list[object] = []
    if q:
        pattern = f"%{q}%"
        clauses.append(
            """(e.inventory_number LIKE ? OR e.name LIKE ? OR e.serial_number LIKE ?
               OR e.model LIKE ? OR e.manufacturer LIKE ? OR p.full_name LIKE ?)"""
        )
        params.extend([pattern] * 6)
    if category_id.isdigit():
        clauses.append("e.category_id = ?")
        params.append(int(category_id))
    if status_code in STATUS_CODES:
        clauses.append("s.code = ?")
        params.append(status_code)
    if location_id.isdigit():
        clauses.append("e.current_location_id = ?")
        params.append(int(location_id))
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    joins = """
        FROM equipment e
        JOIN categories c ON c.id = e.category_id
        JOIN statuses s ON s.id = e.status_id
        LEFT JOIN locations l ON l.id = e.current_location_id
        LEFT JOIN employees p ON p.id = e.current_employee_id
    """
    total = db.execute("SELECT COUNT(*) " + joins + where, params).fetchone()[0]
    rows = db.execute(
        """SELECT e.*, c.name AS category_name, s.code AS status_code,
                  s.name AS status_name, l.name AS location_name,
                  p.full_name AS employee_name
           """ + joins + where + """
           ORDER BY e.updated_at DESC, e.id DESC LIMIT ? OFFSET ?""",
        [*params, per_page, (page - 1) * per_page],
    ).fetchall()
    return render_template(
        "equipment/list.html",
        rows=rows,
        categories=lookup_rows("categories"),
        statuses=lookup_rows("statuses"),
        locations=lookup_rows("locations"),
        q=q,
        category_id=category_id,
        status_code=status_code,
        location_id=location_id,
        page=page,
        per_page=per_page,
        total=total,
    )


@app.route("/equipment/new", methods=["GET", "POST"])
@roles_required("admin", "operator")
def equipment_new():
    if request.method == "POST":
        data, error = validate_equipment_form(request.form)
        if error:
            flash(error, "danger")
            return render_template("equipment/form.html", item=request.form, **equipment_form_data())
        db = get_db()
        now = datetime.now().isoformat(timespec="seconds")
        available_id = db.execute(
            "SELECT id FROM statuses WHERE code = 'available'"
        ).fetchone()["id"]
        try:
            cursor = db.execute(
                """
                INSERT INTO equipment(
                    inventory_number, serial_number, name, category_id, model,
                    manufacturer, received_date, notes, status_id, current_location_id,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data["inventory_number"], data["serial_number"], data["name"],
                    data["category_id"], data["model"], data["manufacturer"],
                    data["received_date"], data["notes"], available_id,
                    data["location_id"], now, now,
                ),
            )
            db.execute(
                """INSERT INTO operations(
                    equipment_id, operation_type, operation_date, registered_by_user_id,
                    to_location_id, to_status_id, note
                ) VALUES (?, 'registration', ?, ?, ?, ?, 'Первичная регистрация оборудования')""",
                (cursor.lastrowid, now, g.user["id"], data["location_id"], available_id),
            )
            db.commit()
        except sqlite3.IntegrityError:
            db.rollback()
            flash("Не удалось сохранить запись. Проверьте уникальность инвентарного номера.", "danger")
            return render_template("equipment/form.html", item=request.form, **equipment_form_data())
        flash("Оборудование добавлено в каталог.", "success")
        return redirect(url_for("equipment_detail", equipment_id=cursor.lastrowid))
    return render_template("equipment/form.html", item={}, **equipment_form_data())


@app.route("/equipment/<int:equipment_id>")
@login_required
def equipment_detail(equipment_id: int):
    db = get_db()
    item = get_equipment(equipment_id)
    history = db.execute(
        """
        SELECT o.*, u.full_name AS operator_name,
               fl.name AS from_location_name, tl.name AS to_location_name,
               fe.full_name AS from_employee_name, te.full_name AS to_employee_name,
               fs.name AS from_status_name, ts.name AS to_status_name
        FROM operations o
        JOIN users u ON u.id = o.registered_by_user_id
        LEFT JOIN locations fl ON fl.id = o.from_location_id
        LEFT JOIN locations tl ON tl.id = o.to_location_id
        LEFT JOIN employees fe ON fe.id = o.from_employee_id
        LEFT JOIN employees te ON te.id = o.to_employee_id
        LEFT JOIN statuses fs ON fs.id = o.from_status_id
        LEFT JOIN statuses ts ON ts.id = o.to_status_id
        WHERE o.equipment_id = ?
        ORDER BY o.operation_date DESC, o.id DESC
        """,
        (equipment_id,),
    ).fetchall()
    return render_template("equipment/detail.html", item=item, history=history)


@app.route("/equipment/<int:equipment_id>/edit", methods=["GET", "POST"])
@roles_required("admin", "operator")
def equipment_edit(equipment_id: int):
    item = get_equipment(equipment_id)
    if item["status_code"] == "retired":
        flash("Списанное оборудование нельзя редактировать.", "warning")
        return redirect(url_for("equipment_detail", equipment_id=equipment_id))
    if request.method == "POST":
        data, error = validate_equipment_form(request.form, existing_id=equipment_id)
        if error:
            flash(error, "danger")
            return render_template(
                "equipment/form.html", item=request.form, editing=True, **equipment_form_data()
            )
        db = get_db()
        old_location_id = item["current_location_id"]
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """
                UPDATE equipment SET inventory_number=?, serial_number=?, name=?,
                    category_id=?, model=?, manufacturer=?, received_date=?, notes=?,
                    current_location_id=?, updated_at=? WHERE id=?
                """,
                (
                    data["inventory_number"], data["serial_number"], data["name"],
                    data["category_id"], data["model"], data["manufacturer"],
                    data["received_date"], data["notes"], data["location_id"],
                    datetime.now().isoformat(timespec="seconds"), equipment_id,
                ),
            )
            if old_location_id != data["location_id"]:
                db.execute(
                    """
                    INSERT INTO operations(
                        equipment_id, operation_type, operation_date, registered_by_user_id,
                        from_location_id, to_location_id, from_employee_id, to_employee_id,
                        from_status_id, to_status_id, note
                    ) VALUES (?, 'move', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        equipment_id, datetime.now().isoformat(timespec="seconds"),
                        g.user["id"], old_location_id, data["location_id"],
                        item["current_employee_id"], item["current_employee_id"],
                        item["status_id"], item["status_id"],
                        "Местонахождение изменено при редактировании карточки",
                    ),
                )
            db.commit()
        except sqlite3.IntegrityError:
            db.rollback()
            flash("Не удалось сохранить запись. Проверьте уникальность инвентарного номера.", "danger")
            return render_template(
                "equipment/form.html", item=request.form, editing=True, **equipment_form_data()
            )
        flash("Изменения сохранены.", "success")
        return redirect(url_for("equipment_detail", equipment_id=equipment_id))
    form_item = dict(item)
    form_item["location_id"] = item["current_location_id"] or ""
    return render_template("equipment/form.html", item=form_item, editing=True, **equipment_form_data())


@app.route("/equipment/<int:equipment_id>/operation/<kind>", methods=["GET", "POST"])
@roles_required("admin", "operator")
def equipment_operation(equipment_id: int, kind: str):
    if kind not in {"issue", "return", "move", "status"}:
        abort(404)
    item = get_equipment(equipment_id)
    if item["status_code"] == "retired":
        flash("Списанное оборудование нельзя перемещать или выдавать.", "warning")
        return redirect(url_for("equipment_detail", equipment_id=equipment_id))
    db = get_db()
    employees = db.execute("SELECT * FROM employees ORDER BY full_name").fetchall()
    locations = lookup_rows("locations")
    available_statuses = [
        row for row in lookup_rows("statuses") if row["code"] != "issued"
    ]
    if request.method == "POST":
        op_date = request.form.get("operation_date", "").strip() or date.today().isoformat()
        note = request.form.get("note", "").strip()
        old_employee = item["current_employee_id"]
        new_employee = old_employee
        old_location = item["current_location_id"]
        new_location = old_location
        old_status = item["status_id"]
        new_status = old_status
        message = None
        try:
            datetime.strptime(op_date, "%Y-%m-%d")
        except ValueError:
            message = "Укажите корректную дату операции."
        if message:
            pass
        elif kind == "issue":
            employee_id = request.form.get("employee_id", "").strip()
            if item["status_code"] != "available":
                message = "Выдать можно только оборудование со статусом «В наличии»."
            elif not employee_id.isdigit() or not db.execute(
                "SELECT id FROM employees WHERE id = ?", (int(employee_id),)
            ).fetchone():
                message = "Выберите сотрудника-получателя."
            else:
                new_employee = int(employee_id)
                new_status = db.execute(
                    "SELECT id FROM statuses WHERE code = 'issued'"
                ).fetchone()["id"]
        elif kind == "return":
            if item["status_code"] != "issued":
                message = "Возврат можно оформить только для выданного оборудования."
            else:
                new_employee = None
                location_id = request.form.get("location_id", "").strip()
                if location_id.isdigit():
                    new_location = int(location_id)
                new_status = db.execute(
                    "SELECT id FROM statuses WHERE code = 'available'"
                ).fetchone()["id"]
        elif kind == "move":
            location_id = request.form.get("location_id", "").strip()
            if not location_id.isdigit() or not db.execute(
                "SELECT id FROM locations WHERE id = ?", (int(location_id),)
            ).fetchone():
                message = "Выберите новое место хранения."
            elif int(location_id) == old_location:
                message = "Новое место совпадает с текущим."
            else:
                new_location = int(location_id)
        elif kind == "status":
            status_id = request.form.get("status_id", "").strip()
            status_row = db.execute(
                "SELECT id, code FROM statuses WHERE id = ?", (status_id,)
            ).fetchone() if status_id.isdigit() else None
            if not status_row or status_row["code"] == "issued":
                message = "Выберите допустимое состояние."
            elif item["status_code"] == "issued":
                message = "Сначала оформите возврат выданного оборудования."
            else:
                new_status = status_row["id"]
        if message:
            flash(message, "danger")
            return render_template(
                "operation/form.html", item=item, kind=kind, employees=employees,
                locations=locations, statuses=available_statuses, form=request.form,
            )
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """UPDATE equipment SET current_location_id=?, current_employee_id=?,
                   status_id=?, updated_at=? WHERE id=?""",
                (
                    new_location, new_employee, new_status,
                    datetime.now().isoformat(timespec="seconds"), equipment_id,
                ),
            )
            db.execute(
                """
                INSERT INTO operations(
                    equipment_id, operation_type, operation_date, registered_by_user_id,
                    from_location_id, to_location_id, from_employee_id, to_employee_id,
                    from_status_id, to_status_id, note
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    equipment_id, kind, op_date, g.user["id"],
                    old_location, new_location, old_employee, new_employee,
                    old_status, new_status, note,
                ),
            )
            db.commit()
        except sqlite3.Error:
            db.rollback()
            flash("Не удалось зарегистрировать операцию. Данные не были изменены.", "danger")
            return redirect(url_for("equipment_detail", equipment_id=equipment_id))
        flash(f"Операция «{OPERATION_LABELS[kind].lower()}» зарегистрирована.", "success")
        if kind in {"issue", "return"}:
            operation_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
            return redirect(url_for("document_act", operation_id=operation_id))
        return redirect(url_for("equipment_detail", equipment_id=equipment_id))
    return render_template(
        "operation/form.html", item=item, kind=kind, employees=employees,
        locations=locations, statuses=available_statuses, form={},
    )


# Пользователи, справочники и резервные копии
@app.route("/users")
@roles_required("admin")
def users_list():
    backup_files = sorted(
        BACKUP_DIR.glob("inventory-*.sqlite3"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    rows = get_db().execute(
        """SELECT u.*, r.code AS role_code, r.name AS role_name
           FROM users u JOIN roles r ON r.id = u.role_id
           ORDER BY u.active DESC, u.full_name"""
    ).fetchall()
    return render_template("users/list.html", rows=rows, backup_files=backup_files)


@app.route("/users/new", methods=["GET", "POST"])
@roles_required("admin")
def user_new():
    roles = get_db().execute("SELECT * FROM roles ORDER BY id").fetchall()
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        full_name = request.form.get("full_name", "").strip()
        password = request.form.get("password", "")
        role_id = request.form.get("role_id", "").strip()
        if not username or not full_name or not role_id.isdigit():
            flash("Заполните имя, логин и роль.", "danger")
        elif len(password) < 10:
            flash("Пароль должен содержать не менее 10 символов.", "danger")
        elif not get_db().execute("SELECT id FROM roles WHERE id=?", (int(role_id),)).fetchone():
            flash("Выбранная роль не найдена.", "danger")
        else:
            try:
                get_db().execute(
                    """INSERT INTO users(username, password_hash, full_name, role_id, created_at)
                       VALUES (?, ?, ?, ?, ?)""",
                    (
                        username, generate_password_hash(password), full_name, int(role_id),
                        datetime.now().isoformat(timespec="seconds"),
                    ),
                )
                get_db().commit()
                flash("Пользователь создан.", "success")
                return redirect(url_for("users_list"))
            except sqlite3.IntegrityError:
                get_db().rollback()
                flash("Такой логин уже занят.", "danger")
    return render_template("users/form.html", roles=roles)


@app.route("/users/<int:user_id>/edit", methods=["GET", "POST"])
@roles_required("admin")
def user_edit(user_id: int):
    db = get_db()
    user = db.execute(
        """SELECT u.*, r.code AS role_code FROM users u
           JOIN roles r ON r.id=u.role_id WHERE u.id=?""",
        (user_id,),
    ).fetchone()
    if not user:
        abort(404)
    roles = db.execute("SELECT * FROM roles ORDER BY id").fetchall()
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        role_id = request.form.get("role_id", "").strip()
        new_password = request.form.get("new_password", "")
        selected_role = db.execute(
            "SELECT code FROM roles WHERE id=?", (role_id,)
        ).fetchone() if role_id.isdigit() else None
        if not full_name or not selected_role:
            flash("Укажите имя пользователя и допустимую роль.", "danger")
        elif new_password and len(new_password) < 10:
            flash("Новый пароль должен содержать не менее 10 символов.", "danger")
        elif user_id == g.user["id"] and selected_role["code"] != "admin":
            flash("Нельзя изменить собственную роль администратора.", "warning")
        else:
            if new_password:
                db.execute(
                    "UPDATE users SET full_name=?, role_id=?, password_hash=? WHERE id=?",
                    (full_name, int(role_id), generate_password_hash(new_password), user_id),
                )
            else:
                db.execute(
                    "UPDATE users SET full_name=?, role_id=? WHERE id=?",
                    (full_name, int(role_id), user_id),
                )
            db.commit()
            flash("Данные пользователя обновлены.", "success")
            return redirect(url_for("users_list"))
    return render_template("users/form.html", roles=roles, editing=True, user=user)


@app.post("/users/<int:user_id>/toggle")
@roles_required("admin")
def user_toggle(user_id: int):
    if user_id == g.user["id"]:
        flash("Нельзя заблокировать собственную учётную запись.", "warning")
        return redirect(url_for("users_list"))
    user = get_db().execute("SELECT id, active FROM users WHERE id=?", (user_id,)).fetchone()
    if not user:
        abort(404)
    get_db().execute("UPDATE users SET active=? WHERE id=?", (0 if user["active"] else 1, user_id))
    get_db().commit()
    flash("Статус учётной записи изменён.", "success")
    return redirect(url_for("users_list"))


@app.route("/directory", methods=["GET", "POST"])
@roles_required("admin", "operator")
def directory():
    if request.method == "POST":
        kind = request.form.get("kind", "")
        name = request.form.get("name", "").strip()
        department = request.form.get("department", "").strip()
        if not name:
            flash("Введите название или ФИО.", "danger")
        else:
            try:
                if kind == "category":
                    get_db().execute("INSERT INTO categories(name) VALUES (?)", (name,))
                elif kind == "location":
                    get_db().execute(
                        "INSERT INTO locations(name, note) VALUES (?, ?)",
                        (name, request.form.get("note", "").strip()),
                    )
                elif kind == "employee":
                    get_db().execute(
                        "INSERT INTO employees(full_name, department) VALUES (?, ?)",
                        (name, department),
                    )
                else:
                    abort(400)
                get_db().commit()
                flash("Справочник обновлён.", "success")
            except sqlite3.IntegrityError:
                get_db().rollback()
                flash("Такая запись уже существует.", "warning")
        return redirect(url_for("directory"))
    return render_template(
        "directory.html",
        categories=lookup_rows("categories"),
        locations=lookup_rows("locations"),
        employees=get_db().execute("SELECT * FROM employees ORDER BY full_name").fetchall(),
    )


@app.post("/admin/backup")
@roles_required("admin")
def backup_now():
    backup = create_backup()
    if backup:
        flash("Резервная копия создана.", "success")
    return redirect(url_for("users_list"))


@app.get("/admin/backup/<path:filename>")
@roles_required("admin")
def download_backup(filename: str):
    if "/" in filename or "\\" in filename or not filename.startswith("inventory-"):
        abort(404)
    path = BACKUP_DIR / filename
    if not path.is_file():
        abort(404)
    return send_file(path, as_attachment=True, download_name=path.name)


# Печатные ведомости, журнал операций и акты
@app.route("/documents")
@login_required
def documents_index():
    return render_template("documents/index.html")


@app.get("/documents/inventory")
@login_required
def document_inventory():
    db = get_db()
    status = request.args.get("status", "")
    clauses: list[str] = []
    params: list[object] = []
    if status in STATUS_CODES:
        clauses.append("s.code = ?")
        params.append(status)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    rows = db.execute(
        """SELECT e.*, c.name AS category_name, s.code AS status_code,
                  s.name AS status_name, l.name AS location_name,
                  p.full_name AS employee_name
           FROM equipment e
           JOIN categories c ON c.id=e.category_id
           JOIN statuses s ON s.id=e.status_id
           LEFT JOIN locations l ON l.id=e.current_location_id
           LEFT JOIN employees p ON p.id=e.current_employee_id
           """ + where + " ORDER BY e.name, e.inventory_number",
        params,
    ).fetchall()
    return render_template("documents/inventory.html", rows=rows, selected_status=status)


@app.get("/documents/operations")
@login_required
def document_operations():
    db = get_db()
    date_from = request.args.get("date_from", "")
    date_to = request.args.get("date_to", "")
    clauses = []
    params: list[object] = []
    if date_from:
        clauses.append("o.operation_date >= ?")
        params.append(date_from)
    if date_to:
        clauses.append("o.operation_date <= ?")
        params.append(date_to + "T23:59:59")
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    rows = db.execute(
        """SELECT o.*, e.inventory_number, e.name AS equipment_name,
                  u.full_name AS operator_name, fl.name AS from_location_name,
                  tl.name AS to_location_name, fe.full_name AS from_employee_name,
                  te.full_name AS to_employee_name, fs.name AS from_status_name,
                  ts.name AS to_status_name
           FROM operations o
           JOIN equipment e ON e.id=o.equipment_id
           JOIN users u ON u.id=o.registered_by_user_id
           LEFT JOIN locations fl ON fl.id=o.from_location_id
           LEFT JOIN locations tl ON tl.id=o.to_location_id
           LEFT JOIN employees fe ON fe.id=o.from_employee_id
           LEFT JOIN employees te ON te.id=o.to_employee_id
           LEFT JOIN statuses fs ON fs.id=o.from_status_id
           LEFT JOIN statuses ts ON ts.id=o.to_status_id
           """ + where + " ORDER BY o.operation_date DESC, o.id DESC",
        params,
    ).fetchall()
    return render_template(
        "documents/operations.html", rows=rows, date_from=date_from, date_to=date_to
    )


@app.get("/documents/act/<int:operation_id>")
@login_required
def document_act(operation_id: int):
    row = get_db().execute(
        """
        SELECT o.*, e.inventory_number, e.name AS equipment_name, e.model,
               e.serial_number, c.name AS category_name, u.full_name AS operator_name,
               fl.name AS from_location_name, tl.name AS to_location_name,
               fe.full_name AS from_employee_name, fe.department AS from_department,
               te.full_name AS to_employee_name, te.department AS to_department,
               fs.name AS from_status_name, ts.name AS to_status_name
        FROM operations o
        JOIN equipment e ON e.id=o.equipment_id
        JOIN categories c ON c.id=e.category_id
        JOIN users u ON u.id=o.registered_by_user_id
        LEFT JOIN locations fl ON fl.id=o.from_location_id
        LEFT JOIN locations tl ON tl.id=o.to_location_id
        LEFT JOIN employees fe ON fe.id=o.from_employee_id
        LEFT JOIN employees te ON te.id=o.to_employee_id
        LEFT JOIN statuses fs ON fs.id=o.from_status_id
        LEFT JOIN statuses ts ON ts.id=o.to_status_id
        WHERE o.id=?
        """,
        (operation_id,),
    ).fetchone()
    if not row:
        abort(404)
    if row["operation_type"] not in {"issue", "return"}:
        flash("Для этой операции отдельный акт не предусмотрен.", "info")
        return redirect(url_for("document_operations"))
    return render_template("documents/act.html", operation=row)


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
def handle_error(error):
    code = getattr(error, "code", 500)
    messages = {
        400: "Запрос не удалось обработать. Обновите страницу и повторите действие.",
        403: "У вашей роли нет доступа к этому разделу.",
        404: "Запрашиваемая страница не найдена.",
    }
    return render_template("error.html", code=code, message=messages.get(code, "Произошла ошибка.")), code


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=True)
