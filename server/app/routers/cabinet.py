"""Кабинет компании. Компания берётся ТОЛЬКО из сессии — чужие данные недоступны."""
import hashlib
import hmac

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import Response

from .. import db, services, telegram
from ..auth import check_pw, client_ip, hash_pw, login_check, login_failed, login_ok
from ..web import LoginRequired, redirect, templates

router = APIRouter(prefix="/cabinet", include_in_schema=False)


def session_mark(company) -> str:
    """Отметка в сессии кабинета: пароль кабинета сменили — прежние сессии (другие браузеры) больше не действуют."""
    return hashlib.sha256(f"cabinet|{company['id']}|{company['cabinet_pass_hash']}".encode()).hexdigest()[:24]


def current_company(request: Request, conn=Depends(db.get_db)):
    cid = request.session.get("company_id") if request.session.get("role") == "company" else None
    company = conn.execute("SELECT * FROM companies WHERE id=?", (cid,)).fetchone() if cid else None
    if not company or not company["is_active"] \
            or not hmac.compare_digest(str(request.session.get("pv") or ""), session_mark(company)):
        request.session.clear()
        raise LoginRequired("/cabinet/login")
    return conn, company


@router.get("/login")
def login_page(request: Request, msg: str = "", err: int = 0):
    return templates.TemplateResponse(request, "login.html", {
        "title": "Кабинет компании", "action": "/cabinet/login",
        "login_label": "Логин компании", "msg": msg, "err": err})


@router.post("/login")
def login(request: Request, login: str = Form(...), password: str = Form(...), conn=Depends(db.get_db)):
    ip = client_ip(request)
    login_check("cabinet", login, ip)
    c = conn.execute("SELECT * FROM companies WHERE login=?", (login.strip(),)).fetchone()
    if not c or not check_pw(password, c["cabinet_pass_hash"]):
        login_failed("cabinet", login, ip)
        return redirect("/cabinet/login", "Неверный логин или пароль", err=True)
    if not c["is_active"]:
        return redirect("/cabinet/login", "Компания отключена", err=True)
    login_ok("cabinet", login, ip)
    request.session.clear()
    request.session.update({"role": "company", "company_id": c["id"], "pv": session_mark(c)})
    return redirect("/cabinet")


@router.post("/logout")
def logout(request: Request):
    request.session.clear()
    return redirect("/cabinet/login")


@router.get("")
def index(request: Request, ctx=Depends(current_company), msg: str = "", err: int = 0):
    conn, company = ctx
    return _page(request, conn, company, msg, err)


def _page(request: Request, conn, company, msg: str = "", err: int = 0, reveal: dict | None = None):
    devices = services.list_devices(conn, company["id"])
    remote_log = conn.execute("SELECT * FROM audit_log WHERE company_id=? AND action IN ('remote_connect', "
                              "'remote_password') ORDER BY id DESC LIMIT 30", (company["id"],)).fetchall()
    response = templates.TemplateResponse(request, "cabinet.html", {
        "title": company["name"] or company["login"], "company": company,
        "subnet": services.subnet(company), "devices": devices,
        "roles": services.list_roles(conn, company["id"]), "role_prefix": "/cabinet/roles/",
        "remote_modes": services.REMOTE_MODES, "remote_access": services.REMOTE_ACCESS,
        "remote_mode": services.remote_mode(company), "remote_log": remote_log,
        "online": sum(d["online"] for d in devices),
        "logs": services.company_logs(conn, company["id"]), "log_prefix": "/cabinet/logs/",
        "tg": tg_view(company), "tg_prefix": "/cabinet/telegram/",
        "action_prefix": "/cabinet/devices/", "logout_url": "/cabinet/logout",
        "remote_cloud": services.remote_cloud(company), "reveal": reveal,
        "msg": msg, "err": err})
    if reveal:   # пароль — только в этом ответе: не в адресе, не в кэше браузера
        response.headers["Cache-Control"] = "no-store"
    return response


def tg_view(company) -> dict:
    """Что показать в блоке «Telegram» (кабинет и суперадмин)."""
    code = telegram.link_code(company)
    return {"enabled": telegram.enabled(), "bot": telegram.bot_username, "chat": company["tg_chat_title"] or
            ("группа" if company["tg_chat_id"] else ""), "linked": bool(company["tg_chat_id"]), "code": code,
            "url": telegram.link_url(code), "ttl": telegram.LINK_TTL // 60}


def log_response(conn, company_id: int, log_id: int):
    found = services.log_file(conn, company_id, log_id)
    if not found:
        return None
    name, text = found
    return Response(text, media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/logs/{log_id}")
def download_log(log_id: int, ctx=Depends(current_company)):
    conn, company = ctx
    return log_response(conn, company["id"], log_id) or redirect("/cabinet", "Журнал не найден", err=True)


@router.post("/telegram/link")
def telegram_link(ctx=Depends(current_company)):
    conn, company = ctx
    if not telegram.enabled():
        return redirect("/cabinet", "Telegram-бот не настроен на сервере Retix Hub", err=True)
    telegram.new_link_code(conn, company)
    return redirect("/cabinet#telegram", f"Код создан, действует {telegram.LINK_TTL // 60} минут")


@router.post("/telegram/unlink")
def telegram_unlink(ctx=Depends(current_company)):
    conn, company = ctx
    telegram.unlink(conn, company, "кабинет")
    return redirect("/cabinet#telegram", "Группа Telegram отключена")


@router.post("/telegram/test")
def telegram_test(ctx=Depends(current_company)):
    conn, company = ctx
    if not company["tg_chat_id"]:
        return redirect("/cabinet#telegram", "Группа Telegram не подключена", err=True)
    telegram.send(company["tg_chat_id"], "Проверка: сообщения от Retix Hub приходят в эту группу ✅")
    return redirect("/cabinet#telegram", "Проверочное сообщение отправлено в группу")


@router.post("/devices/{device_id}/rustdesk_password")
def rustdesk_password(request: Request, device_id: int, ctx=Depends(current_company)):
    """Пароль RustDesk ПК «без согласия» — подключиться через облако RustDesk по ID из любого места."""
    conn, company = ctx
    dev = conn.execute("SELECT * FROM devices WHERE id=? AND company_id=?", (device_id, company["id"])).fetchone()
    if not dev:
        return redirect("/cabinet", "Устройство не найдено", err=True)
    try:
        reveal = services.give_remote_password(conn, company, dev, "кабинет")
    except ValueError as e:
        return redirect("/cabinet", str(e), err=True)
    telegram.notify_remote_password(company, reveal, "в кабинете")
    return _page(request, conn, company, reveal=reveal)


@router.post("/devices/{device_id}/{action}")
def device_action(device_id: int, action: str, value: str = Form(""), ctx=Depends(current_company)):
    conn, company = ctx
    try:
        msg = services.device_action(conn, company["id"], device_id, action, value, actor="кабинет")
    except (LookupError, ValueError) as e:
        return redirect("/cabinet", str(e), err=True)
    return redirect("/cabinet", msg)


@router.post("/roles/add")
def role_add(value: str = Form(""), ctx=Depends(current_company)):
    conn, company = ctx
    return role_redirect("/cabinet", conn, company["id"], "add", 0, value, "кабинет")


@router.post("/roles/{role_id}/{action}")
def role_change(role_id: int, action: str, value: str = Form(""), ctx=Depends(current_company)):
    conn, company = ctx
    return role_redirect("/cabinet", conn, company["id"], action, role_id, value, "кабинет")


def role_redirect(url: str, conn, company_id: int, action: str, role_id: int, value: str, actor: str):
    """Роли компании (кабинет и суперадмин): действие и возврат к блоку «Роли»."""
    try:
        msg = services.role_action(conn, company_id, action, role_id, value, actor=actor)
    except (LookupError, ValueError) as e:
        return redirect(url + "#roles", str(e), err=True)
    return redirect(url + "#roles", msg)


@router.post("/settings")
def settings(require_approval: str = Form(""), full_lan: str = Form(""),
             share_name: str = Form("share"), share_ports: str = Form("445"),
             remote_mode: str | None = Form(None), remote_cloud: str = Form(""), hosts_names: str = Form(""),
             ctx=Depends(current_company)):
    conn, company = ctx
    remote = services.remote_mode(company) if remote_mode is None else services.clean_remote_mode(remote_mode)
    if remote is None:
        return redirect("/cabinet", "Неизвестный режим удалённого управления", err=True)
    ports = services.clean_ports(share_ports)
    if not ports:
        return redirect("/cabinet", "Порты: числа через запятую, например 445", err=True)
    share_name = share_name.strip()
    if not services.SHARE_RE.match(share_name):
        return redirect("/cabinet", "Недопустимое имя общей папки", err=True)
    with db.write_lock:
        cloud = 1 if remote_cloud and remote != "off" else 0
        conn.execute("UPDATE companies SET require_approval=?, full_lan=?, share_name=?, share_ports=?, remote_mode=?, "
                     "remote_cloud=?, hosts_names=? WHERE id=?",
                     (1 if require_approval else 0, 1 if full_lan else 0, share_name, ports, remote, cloud,
                      1 if hosts_names else 0, company["id"]))
        services.audit(conn, company["id"], "settings", f"approval={bool(require_approval)} full_lan={bool(full_lan)} "
                                                        f"ports={ports} remote={remote} cloud={bool(cloud)} "
                                                        f"hosts={bool(hosts_names)}")
        conn.commit()
        services.reconcile(conn)
    return redirect("/cabinet", "Настройки сохранены")


@router.post("/join-password")
def join_password(new_password: str = Form(...), kick_all: str = Form(""), ctx=Depends(current_company)):
    conn, company = ctx
    if len(new_password) < 6:
        return redirect("/cabinet", "Пароль минимум 6 символов", err=True)
    with db.write_lock:
        conn.execute("UPDATE companies SET join_pass_hash=? WHERE id=?", (hash_pw(new_password), company["id"]))
        if kick_all:
            # токены сброшены и пиры сняты с wg0 — ПК отключены от сети, пока не войдут с новым паролем
            services.revoke_tokens(conn, "company_id=?", (company["id"],))
        services.audit(conn, company["id"], "join_password", "kick_all" if kick_all else "")
        conn.commit()
        if kick_all:
            services.reconcile(conn)
    return redirect("/cabinet", "Пароль подключения изменён" + (", все устройства должны войти заново" if kick_all else ""))


@router.post("/cabinet-password")
def cabinet_password(request: Request, old_password: str = Form(...), new_password: str = Form(...),
                     ctx=Depends(current_company)):
    conn, company = ctx
    if not check_pw(old_password, company["cabinet_pass_hash"]):
        return redirect("/cabinet", "Текущий пароль неверный", err=True)
    if len(new_password) < 6:
        return redirect("/cabinet", "Пароль минимум 6 символов", err=True)
    conn.execute("UPDATE companies SET cabinet_pass_hash=? WHERE id=?", (hash_pw(new_password), company["id"]))
    services.audit(conn, company["id"], "cabinet_password")
    conn.commit()
    # другие сессии этого кабинета завершаются (отметка в них — от старого пароля), эта — остаётся
    request.session["pv"] = session_mark(conn.execute("SELECT * FROM companies WHERE id=?", (company["id"],)).fetchone())
    return redirect("/cabinet", "Пароль кабинета изменён")
