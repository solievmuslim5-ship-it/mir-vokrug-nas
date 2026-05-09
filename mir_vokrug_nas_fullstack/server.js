
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, "public");
const DATA_DIR = path.join(ROOT, "data");
const DB_FILE = path.join(DATA_DIR, "db.json");

const MAX_BODY = 8 * 1024 * 1024;

function uid(prefix = "id") {
  return prefix + "_" + crypto.randomBytes(10).toString("hex");
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.pbkdf2Sync(String(password), salt, 120000, 32, "sha256").toString("hex");
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, hash] = String(stored || "").split(":");
  if (!salt || !hash) return false;
  const test = crypto.pbkdf2Sync(String(password), salt, 120000, 32, "sha256").toString("hex");
  return crypto.timingSafeEqual(Buffer.from(hash, "hex"), Buffer.from(test, "hex"));
}

function now() {
  return new Date().toISOString();
}

function defaultDb() {
  const adminPassword = hashPassword("mir2026");
  return {
    users: [
      {
        id: "user_admin",
        name: "Редактор",
        group: "Администрация",
        login: "admin",
        passwordHash: adminPassword,
        role: "editor",
        createdAt: now()
      }
    ],
    sessions: [],
    posts: [
      {
        id: uid("post"),
        title: "Прогулка по лесной тропе",
        date: "12 апреля 2026",
        place: "Сосновый бор",
        children: "6Б класс, 16 человек",
        level: "Лёгкий маршрут",
        emoji: "🌲",
        photo: "",
        description: "Ребята прошли учебный маршрут, познакомились с правилами поведения в лесу и научились отмечать важные точки пути.",
        createdAt: now(),
        comments: []
      },
      {
        id: uid("post"),
        title: "Экскурсия к старой крепости",
        date: "26 апреля 2026",
        place: "Исторический маршрут",
        children: "7А класс, 21 человек",
        level: "Учебная экскурсия",
        emoji: "🏛️",
        photo: "",
        description: "Участники клуба узнали историю местности, сделали фотографии для школьного стенда и подготовили мини-рассказы о поездке.",
        createdAt: now(),
        comments: []
      },
      {
        id: uid("post"),
        title: "День туристических навыков",
        date: "4 мая 2026",
        place: "Школьный двор и парк",
        children: "5–8 классы, 28 человек",
        level: "Средний маршрут",
        emoji: "🏕️",
        photo: "",
        description: "Мы учились собирать рюкзак, ставить палатку, читать условные обозначения на карте и работать в команде.",
        createdAt: now(),
        comments: []
      }
    ],
    ideas: [],
    hikes: [
      {
        id: uid("hike"),
        title: "Прогулка в городской лесопарк",
        date: "18 мая 2026",
        place: "Лесопарк",
        status: "open",
        take: "вода, перекус, удобная обувь",
        description: "Лёгкий маршрут для знакомства с правилами движения группой.",
        joined: [],
        createdAt: now()
      },
      {
        id: uid("hike"),
        title: "Экскурсия в краеведческий музей",
        date: "25 мая 2026",
        place: "Краеведческий музей",
        status: "open",
        take: "блокнот, ручка, телефон для фото",
        description: "Учебная экскурсия для сбора материалов о родном крае.",
        joined: [],
        createdAt: now()
      }
    ],
    news: [
      {
        id: uid("news"),
        title: "Открыт набор идей для майских маршрутов",
        text: "Участники клуба могут предложить новый маршрут через личный аккаунт. Лучшие идеи появятся в общем разделе.",
        date: "Май 2026",
        createdAt: now()
      }
    ],
    gallery: [],
    photoSubmissions: [],
    monthRoute: {
      title: "Лесная тропа открытий",
      date: "Май 2026",
      place: "Сосновый бор",
      level: "Лёгкий маршрут",
      photo: "",
      description: "Маршрут месяца подходит для первого школьного похода: спокойная тропа, красивые места для наблюдений и возможность провести занятие по ориентированию."
    },
    notifications: []
  };
}

function ensureDb() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(DB_FILE)) {
    fs.writeFileSync(DB_FILE, JSON.stringify(defaultDb(), null, 2), "utf-8");
  }
}

function readDb() {
  ensureDb();
  return JSON.parse(fs.readFileSync(DB_FILE, "utf-8"));
}

function writeDb(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), "utf-8");
}

function publicUser(user) {
  if (!user) return null;
  return {
    id: user.id,
    name: user.name,
    group: user.group,
    login: user.login,
    role: user.role
  };
}

function getToken(req) {
  const header = req.headers.authorization || "";
  if (header.startsWith("Bearer ")) return header.slice(7);
  return "";
}

function getCurrentUser(req, db) {
  const token = getToken(req);
  if (!token) return null;
  const session = db.sessions.find(s => s.token === token);
  if (!session) return null;
  return db.users.find(u => u.id === session.userId) || null;
}

function send(res, status, data, type = "application/json") {
  const body = type === "application/json" ? JSON.stringify(data) : data;
  res.writeHead(status, {
    "Content-Type": type + "; charset=utf-8",
    "Cache-Control": "no-store"
  });
  res.end(body);
}

function sendError(res, status, message) {
  send(res, status, { error: message });
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", chunk => {
      body += chunk;
      if (body.length > MAX_BODY) {
        reject(new Error("Слишком большой запрос"));
        req.destroy();
      }
    });
    req.on("end", () => {
      if (!body) return resolve({});
      try {
        resolve(JSON.parse(body));
      } catch {
        reject(new Error("Некорректный JSON"));
      }
    });
  });
}

function safeText(value, max = 5000) {
  return String(value || "").trim().slice(0, max);
}

function addNotification(db, userId, text, type = "info") {
  db.notifications.unshift({
    id: uid("note"),
    userId,
    text,
    type,
    read: false,
    createdAt: now()
  });
}

function addNotificationToEditors(db, text, type = "info") {
  db.users.filter(u => u.role === "editor" || u.role === "admin").forEach(u => {
    addNotification(db, u.id, text, type);
  });
}

function sanitizeState(db, user) {
  return {
    me: publicUser(user),
    posts: db.posts,
    ideas: db.ideas,
    hikes: db.hikes,
    news: db.news,
    gallery: db.gallery,
    photoSubmissions: user && (user.role === "editor" || user.role === "admin") ? db.photoSubmissions : [],
    monthRoute: db.monthRoute,
    users: user && (user.role === "editor" || user.role === "admin")
      ? db.users.map(publicUser)
      : [],
    notifications: user
      ? db.notifications.filter(n => n.userId === user.id).slice(0, 30)
      : []
  };
}

function mimeFor(file) {
  if (file.endsWith(".html")) return "text/html";
  if (file.endsWith(".css")) return "text/css";
  if (file.endsWith(".js")) return "application/javascript";
  if (file.endsWith(".png")) return "image/png";
  if (file.endsWith(".jpg") || file.endsWith(".jpeg")) return "image/jpeg";
  if (file.endsWith(".svg")) return "image/svg+xml";
  return "text/plain";
}

async function handleApi(req, res, pathname) {
  const db = readDb();
  const user = getCurrentUser(req, db);
  const isEditor = user && (user.role === "editor" || user.role === "admin");

  if (req.method === "GET" && pathname === "/api/state") {
    return send(res, 200, sanitizeState(db, user));
  }

  if (req.method === "POST" && pathname === "/api/register") {
    const body = await parseBody(req);
    const name = safeText(body.name, 80);
    const group = safeText(body.group, 50);
    const login = safeText(body.login, 40).toLowerCase();
    const password = safeText(body.password, 100);

    if (name.length < 2 || login.length < 3 || password.length < 4) {
      return sendError(res, 400, "Заполните имя, логин от 3 символов и пароль от 4 символов.");
    }

    if (!/^[a-zа-я0-9._-]+$/i.test(login)) {
      return sendError(res, 400, "Логин может содержать буквы, цифры, точку, дефис и нижнее подчёркивание.");
    }

    if (db.users.some(u => u.login === login)) {
      return sendError(res, 409, "Такой логин уже занят.");
    }

    const newUser = {
      id: uid("user"),
      name,
      group,
      login,
      passwordHash: hashPassword(password),
      role: "user",
      createdAt: now()
    };

    db.users.push(newUser);
    const token = uid("token");
    db.sessions.push({ token, userId: newUser.id, createdAt: now() });
    addNotification(db, newUser.id, "Аккаунт создан. Теперь можно отправлять идеи и записываться на походы.", "ok");
    writeDb(db);
    return send(res, 200, { token, me: publicUser(newUser) });
  }

  if (req.method === "POST" && pathname === "/api/login") {
    const body = await parseBody(req);
    const login = safeText(body.login, 40).toLowerCase();
    const password = safeText(body.password, 100);

    const found = db.users.find(u => u.login === login);
    if (!found || !verifyPassword(password, found.passwordHash)) {
      return sendError(res, 401, "Неверный логин или пароль.");
    }

    const token = uid("token");
    db.sessions.push({ token, userId: found.id, createdAt: now() });
    writeDb(db);
    return send(res, 200, { token, me: publicUser(found) });
  }

  if (req.method === "POST" && pathname === "/api/logout") {
    const token = getToken(req);
    if (token) {
      db.sessions = db.sessions.filter(s => s.token !== token);
      writeDb(db);
    }
    return send(res, 200, { ok: true });
  }

  if (req.method === "POST" && pathname === "/api/notifications/read") {
    if (!user) return sendError(res, 401, "Нужен вход.");
    db.notifications.forEach(n => {
      if (n.userId === user.id) n.read = true;
    });
    writeDb(db);
    return send(res, 200, { ok: true });
  }

  if (req.method === "POST" && pathname === "/api/ideas") {
    if (!user) return sendError(res, 401, "Нужен вход.");
    const body = await parseBody(req);
    const idea = {
      id: uid("idea"),
      title: safeText(body.title, 160),
      place: safeText(body.place, 120),
      group: safeText(body.group, 80),
      type: safeText(body.type, 40) || "Поход",
      description: safeText(body.description, 3000),
      photo: safeText(body.photo, 6000000),
      authorId: user.id,
      authorLogin: user.login,
      authorName: user.name,
      authorClass: user.group,
      status: "waiting",
      editorComment: "",
      likes: [],
      createdAt: now()
    };

    if (!idea.title || !idea.place || !idea.description) {
      return sendError(res, 400, "Заполните название, место и описание.");
    }

    db.ideas.unshift(idea);
    addNotification(db, user.id, "Идея отправлена редактору на проверку.", "ok");
    addNotificationToEditors(db, `Новая идея от ${user.name}: «${idea.title}».`, "info");
    writeDb(db);
    return send(res, 200, idea);
  }

  const ideaLikeMatch = pathname.match(/^\/api\/ideas\/([^/]+)\/like$/);
  if (req.method === "POST" && ideaLikeMatch) {
    if (!user) return sendError(res, 401, "Нужен вход.");
    const idea = db.ideas.find(i => i.id === ideaLikeMatch[1]);
    if (!idea) return sendError(res, 404, "Идея не найдена.");
    idea.likes = idea.likes || [];
    const idx = idea.likes.indexOf(user.id);
    if (idx >= 0) idea.likes.splice(idx, 1);
    else idea.likes.push(user.id);
    writeDb(db);
    return send(res, 200, idea);
  }

  const ideaModerateMatch = pathname.match(/^\/api\/ideas\/([^/]+)\/moderate$/);
  if (req.method === "POST" && ideaModerateMatch) {
    if (!isEditor) return sendError(res, 403, "Нужны права редактора.");
    const body = await parseBody(req);
    const idea = db.ideas.find(i => i.id === ideaModerateMatch[1]);
    if (!idea) return sendError(res, 404, "Идея не найдена.");

    const action = safeText(body.action, 30);
    idea.editorComment = safeText(body.editorComment, 1000);

    if (action === "publish") {
      idea.status = "published";
      if (!idea.editorComment) idea.editorComment = "Идея одобрена и опубликована.";
      db.posts.unshift({
        id: uid("post"),
        title: idea.title,
        date: "Идея участника",
        place: idea.place,
        children: idea.group,
        level: idea.type,
        emoji: idea.type === "Экскурсия" ? "🏛️" : idea.type === "Туристическая игра" ? "🏕️" : "🌲",
        photo: idea.photo || "",
        description: idea.description + ` Предложил(а): ${idea.authorName}.`,
        createdAt: now(),
        comments: []
      });
      addNotification(db, idea.authorId, `Ваша идея «${idea.title}» опубликована.`, "ok");
    } else if (action === "reject") {
      idea.status = "rejected";
      if (!idea.editorComment) idea.editorComment = "Идея пока не подходит для публикации. Можно доработать описание.";
      addNotification(db, idea.authorId, `Ваша идея «${idea.title}» отклонена.`, "warn");
    } else if (action === "delete") {
      db.ideas = db.ideas.filter(i => i.id !== idea.id);
    }

    writeDb(db);
    return send(res, 200, { ok: true });
  }

  if (req.method === "POST" && pathname === "/api/posts") {
    if (!isEditor) return sendError(res, 403, "Нужны права редактора.");
    const body = await parseBody(req);
    const post = {
      id: uid("post"),
      title: safeText(body.title, 160),
      date: safeText(body.date, 80),
      place: safeText(body.place, 120),
      children: safeText(body.children, 120),
      level: safeText(body.level, 60),
      emoji: safeText(body.emoji, 10) || "🌲",
      photo: safeText(body.photo, 6000000),
      description: safeText(body.description, 4000),
      createdAt: now(),
      comments: []
    };
    if (!post.title || !post.description) return sendError(res, 400, "Заполните название и описание.");
    db.posts.unshift(post);
    addNotificationToEditors(db, `Опубликован новый пост: «${post.title}».`, "ok");
    writeDb(db);
    return send(res, 200, post);
  }

  const postDeleteMatch = pathname.match(/^\/api\/posts\/([^/]+)$/);
  if (req.method === "DELETE" && postDeleteMatch) {
    if (!isEditor) return sendError(res, 403, "Нужны права редактора.");
    db.posts = db.posts.filter(p => p.id !== postDeleteMatch[1]);
    writeDb(db);
    return send(res, 200, { ok: true });
  }

  const commentMatch = pathname.match(/^\/api\/posts\/([^/]+)\/comments$/);
  if (req.method === "POST" && commentMatch) {
    if (!user) return sendError(res, 401, "Нужен вход.");
    const body = await parseBody(req);
    const post = db.posts.find(p => p.id === commentMatch[1]);
    if (!post) return sendError(res, 404, "Пост не найден.");
    const text = safeText(body.text, 1000);
    if (!text) return sendError(res, 400, "Комментарий пустой.");
    post.comments = post.comments || [];
    post.comments.unshift({
      id: uid("comment"),
      userId: user.id,
      author: user.name,
      text,
      createdAt: now()
    });
    writeDb(db);
    return send(res, 200, post);
  }

  const commentDeleteMatch = pathname.match(/^\/api\/posts\/([^/]+)\/comments\/([^/]+)$/);
  if (req.method === "DELETE" && commentDeleteMatch) {
    if (!isEditor) return sendError(res, 403, "Нужны права редактора.");
    const post = db.posts.find(p => p.id === commentDeleteMatch[1]);
    if (!post) return sendError(res, 404, "Пост не найден.");
    post.comments = (post.comments || []).filter(c => c.id !== commentDeleteMatch[2]);
    writeDb(db);
    return send(res, 200, post);
  }

  if (req.method === "POST" && pathname === "/api/hikes") {
    if (!isEditor) return sendError(res, 403, "Нужны права редактора.");
    const body = await parseBody(req);
    const hike = {
      id: uid("hike"),
      title: safeText(body.title, 160),
      date: safeText(body.date, 80),
      place: safeText(body.place, 120),
      status: safeText(body.status, 20) || "open",
      take: safeText(body.take, 500),
      description: safeText(body.description, 3000),
      joined: [],
      createdAt: now()
    };
    db.hikes.unshift(hike);
    writeDb(db);
    return send(res, 200, hike);
  }

  const hikeJoinMatch = pathname.match(/^\/api\/hikes\/([^/]+)\/join$/);
  if (req.method === "POST" && hikeJoinMatch) {
    if (!user) return sendError(res, 401, "Нужен вход.");
    const body = await parseBody(req);
    const hike = db.hikes.find(h => h.id === hikeJoinMatch[1]);
    if (!hike) return sendError(res, 404, "Поход не найден.");
    if (hike.status !== "open") return sendError(res, 400, "Запись закрыта.");

    hike.joined = hike.joined || [];
    const exists = hike.joined.find(j => j.userId === user.id);
    if (exists) {
      hike.joined = hike.joined.filter(j => j.userId !== user.id);
      addNotification(db, user.id, `Запись на «${hike.title}» отменена.`, "info");
    } else {
      const form = body.form || {};
      hike.joined.push({
        userId: user.id,
        name: user.name,
        group: user.group,
        parentPhone: safeText(form.parentPhone, 80),
        health: safeText(form.health, 500),
        experience: safeText(form.experience, 500),
        agree: Boolean(form.agree),
        createdAt: now()
      });
      addNotification(db, user.id, `Вы записаны на поход «${hike.title}».`, "ok");
      addNotificationToEditors(db, `${user.name} записался/записалась на «${hike.title}».`, "info");
    }

    writeDb(db);
    return send(res, 200, hike);
  }

  const hikeDeleteMatch = pathname.match(/^\/api\/hikes\/([^/]+)$/);
  if (req.method === "DELETE" && hikeDeleteMatch) {
    if (!isEditor) return sendError(res, 403, "Нужны права редактора.");
    db.hikes = db.hikes.filter(h => h.id !== hikeDeleteMatch[1]);
    writeDb(db);
    return send(res, 200, { ok: true });
  }

  if (req.method === "POST" && pathname === "/api/news") {
    if (!isEditor) return sendError(res, 403, "Нужны права редактора.");
    const body = await parseBody(req);
    const news = {
      id: uid("news"),
      title: safeText(body.title, 160),
      text: safeText(body.text, 3000),
      date: safeText(body.date, 80),
      createdAt: now()
    };
    db.news.unshift(news);
    writeDb(db);
    return send(res, 200, news);
  }

  if (req.method === "POST" && pathname === "/api/gallery") {
    if (!isEditor) return sendError(res, 403, "Нужны права редактора.");
    const body = await parseBody(req);
    const item = {
      id: uid("gallery"),
      title: safeText(body.title, 160),
      caption: safeText(body.caption, 250),
      photo: safeText(body.photo, 6000000),
      source: "editor",
      createdAt: now()
    };
    if (!item.photo) return sendError(res, 400, "Нужно фото.");
    db.gallery.unshift(item);
    writeDb(db);
    return send(res, 200, item);
  }

  if (req.method === "POST" && pathname === "/api/photo-submissions") {
    if (!user) return sendError(res, 401, "Нужен вход.");
    const body = await parseBody(req);
    const item = {
      id: uid("photo"),
      title: safeText(body.title, 160),
      caption: safeText(body.caption, 250),
      photo: safeText(body.photo, 6000000),
      authorId: user.id,
      authorName: user.name,
      status: "waiting",
      createdAt: now()
    };
    if (!item.photo) return sendError(res, 400, "Нужно фото.");
    db.photoSubmissions.unshift(item);
    addNotification(db, user.id, "Фото отправлено на модерацию.", "ok");
    addNotificationToEditors(db, `Новое фото на модерацию от ${user.name}.`, "info");
    writeDb(db);
    return send(res, 200, item);
  }

  const photoModerateMatch = pathname.match(/^\/api\/photo-submissions\/([^/]+)\/moderate$/);
  if (req.method === "POST" && photoModerateMatch) {
    if (!isEditor) return sendError(res, 403, "Нужны права редактора.");
    const body = await parseBody(req);
    const item = db.photoSubmissions.find(p => p.id === photoModerateMatch[1]);
    if (!item) return sendError(res, 404, "Фото не найдено.");
    const action = safeText(body.action, 20);

    if (action === "publish") {
      item.status = "published";
      db.gallery.unshift({
        id: uid("gallery"),
        title: item.title,
        caption: item.caption + ` Автор: ${item.authorName}.`,
        photo: item.photo,
        source: "user",
        createdAt: now()
      });
      addNotification(db, item.authorId, `Ваше фото «${item.title}» опубликовано в галерее.`, "ok");
    } else if (action === "reject") {
      item.status = "rejected";
      addNotification(db, item.authorId, `Ваше фото «${item.title}» отклонено.`, "warn");
    } else if (action === "delete") {
      db.photoSubmissions = db.photoSubmissions.filter(p => p.id !== item.id);
    }

    writeDb(db);
    return send(res, 200, { ok: true });
  }

  if (req.method === "POST" && pathname === "/api/month-route") {
    if (!isEditor) return sendError(res, 403, "Нужны права редактора.");
    const body = await parseBody(req);
    db.monthRoute = {
      title: safeText(body.title, 160),
      date: safeText(body.date, 80),
      place: safeText(body.place, 120),
      level: safeText(body.level, 80),
      description: safeText(body.description, 3000),
      photo: safeText(body.photo, 6000000) || db.monthRoute.photo || ""
    };
    writeDb(db);
    return send(res, 200, db.monthRoute);
  }

  return sendError(res, 404, "API route not found");
}

function serveStatic(req, res, pathname) {
  let filePath = pathname === "/" ? path.join(PUBLIC_DIR, "index.html") : path.join(PUBLIC_DIR, pathname);
  const normalized = path.normalize(filePath);
  if (!normalized.startsWith(PUBLIC_DIR)) {
    return sendError(res, 403, "Forbidden");
  }

  fs.readFile(normalized, (err, data) => {
    if (err) {
      fs.readFile(path.join(PUBLIC_DIR, "index.html"), (fallbackErr, fallbackData) => {
        if (fallbackErr) return sendError(res, 404, "Not found");
        send(res, 200, fallbackData, "text/html");
      });
      return;
    }
    send(res, 200, data, mimeFor(normalized));
  });
}

ensureDb();

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host}`);
    const pathname = decodeURIComponent(url.pathname);

    if (pathname.startsWith("/api/")) {
      await handleApi(req, res, pathname);
      return;
    }

    serveStatic(req, res, pathname);
  } catch (err) {
    sendError(res, 500, err.message || "Server error");
  }
});

server.listen(PORT, () => {
  console.log(`Сайт «Мир вокруг нас» запущен: http://localhost:${PORT}`);
  console.log(`Редактор: login admin / password mir2026`);
});
