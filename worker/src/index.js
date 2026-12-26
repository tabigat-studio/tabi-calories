// Tabi Calories (Tabigat Studio) — отдельное приложение калорий.
// В самом Tabi подсчёта калорий нет: здесь Tabi внутри считает еду.
// По словам — собственная таблица продуктов в этом коде, без чужих моделей.
// По фото — Workers AI vision только узнаёт блюдо и ингредиенты,
// калории и БЖУ считает та же собственная таблица. Честно и приблизительно.

const enc = new TextEncoder();
const uid = () => crypto.randomUUID();
const nowIso = () => new Date().toISOString();
const PAGES_ORIGIN = "https://tabigat-studio.github.io";
const VISION_MODEL = "@cf/meta/llama-3.2-11b-vision-instruct";
// При деплое через API сюда встраивается статика из public/; при деплое
// через Wrangler работает привязка ASSETS и это значение не нужно.
const EMBEDDED_ASSETS = null;

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...extra } });
}
const err = (status, message) => json({ ok: false, error: message }, status);
function b64(bytes) { let s = ""; for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b); return btoa(s); }
function unb64(str) { const bin = atob(str); const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; }
async function sha256Hex(text) {
  const d = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
const PBKDF2_ITERATIONS = 100000; // максимум WebCrypto в Workers
async function hashPassword(password, saltB64) {
  const salt = saltB64 ? unb64(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS }, key, 256);
  return { hash: b64(bits), salt: b64(salt) };
}
function timingSafeEqual(a, b) {
  const x = enc.encode(String(a)), y = enc.encode(String(b));
  if (x.length !== y.length) return false;
  let diff = 0; for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}
const randomToken = () => b64(crypto.getRandomValues(new Uint8Array(32))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
function corsHeaders(request) {
  if (request.headers.get("origin") !== PAGES_ORIGIN) return {};
  return { "access-control-allow-origin": PAGES_ORIGIN, "access-control-allow-credentials": "true",
    "access-control-allow-methods": "GET, POST, PATCH, DELETE, OPTIONS", "access-control-allow-headers": "content-type, authorization",
    "access-control-max-age": "86400", vary: "Origin" };
}
function withCors(request, response) {
  const extra = corsHeaders(request); if (!Object.keys(extra).length) return response;
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(extra)) headers.set(k, v);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}
function sessionCookie(request, token, maxAge) {
  const cross = request.headers.get("origin") === PAGES_ORIGIN;
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  return `tabi_calories_session=${token}; Path=/; HttpOnly; ${cross ? "SameSite=None; Secure" : "SameSite=Lax"}; Max-Age=${maxAge}${secure && !cross ? secure : ""}`;
}
function readCookie(request, name) {
  for (const part of (request.headers.get("cookie") || "").split(";")) {
    const [k, ...rest] = part.trim().split("="); if (k === name) return rest.join("=");
  } return null;
}
const validEmail = (e) => typeof e === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 254;
function requestToken(request) {
  const auth = request.headers.get("authorization") || "";
  if (auth.startsWith("Bearer ")) return auth.slice(7).trim() || null;
  return readCookie(request, "tabi_calories_session");
}
async function currentUser(request, env) {
  const token = requestToken(request); if (!token) return null;
  const row = await env.DB.prepare(
    `SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?`
  ).bind(await sha256Hex(token), nowIso()).first();
  return row || null;
}
async function startSession(request, env, userId) {
  const token = randomToken();
  const days = Math.min(90, Math.max(1, parseInt(env.SESSION_DAYS || "30", 10) || 30));
  await env.DB.prepare("INSERT INTO sessions (id,user_id,token_hash,expires_at) VALUES (?,?,?,?)")
    .bind(uid(), userId, await sha256Hex(token), new Date(Date.now() + days * 86400000).toISOString()).run();
  return { token, cookie: sessionCookie(request, token, days * 86400), days };
}
const publicUser = (u) => ({ id: u.id, email: u.email, display_name: u.display_name, role: u.role, status: u.status });
async function audit(env, actorId, action, target) {
  try { await env.DB.prepare("INSERT INTO audit_events (id,actor_user_id,action,target) VALUES (?,?,?,?)").bind(uid(), actorId || null, action, target || null).run(); } catch {}
}

// ===== Собственная таблица еды Tabi: на 100 г [ккал, белки, жиры, углеводы], обычная порция г =====
// Значения приблизительные, для домашнего подсчёта, не медицинская точность.
const FOODS = [
  // --- Добавлено по просьбе Даниэля «многие блюда»: татарские, кавказские, европейские, азиатские, фастфуд, супы, салаты, завтраки ---
  ["эчпочмак", ["эчпочмак", "echpochmak", "треугольник с мясом"], 280, 10, 13, 30, 180, 90],
  ["перемяч", ["перемяч", "peremyach"], 300, 11, 15, 29, 180, 90],
  ["кыстыбый", ["кыстыбый", "kystyby"], 230, 5, 9, 32, 200, 100],
  ["зур бэлиш", ["зур бэлиш", "зур балиш", "бэлиш", "belish"], 260, 9, 13, 27, 300],
  ["чак-чак", ["чак-чак", "чак чак", "chak-chak"], 450, 6, 20, 60, 80],
  ["губадия", ["губадия", "gubadiya"], 300, 7, 14, 36, 150],
  ["токмач", ["токмач", "tokmach", "суп-лапша татарская"], 70, 4, 2.5, 8, 350],
  ["азу по-татарски", ["азу", "azu"], 160, 12, 9, 8, 300],
  ["бешбармак", ["бешбармак", "beshbarmak"], 200, 13, 10, 14, 400],
  ["казы", ["казылык", "казы", "kazy"], 380, 16, 34, 1, 80],
  ["люля-кебаб", ["люля", "lula kebab", "lyulya"], 260, 18, 19, 3, 200],
  ["долма", ["долма", "dolma"], 170, 9, 9, 13, 300, 50],
  ["чахохбили", ["чахохбили", "chakhokhbili"], 150, 16, 7, 5, 300],
  ["сациви", ["сациви", "satsivi"], 190, 14, 13, 4, 250],
  ["шурпа", ["шурпа", "shurpa"], 80, 6, 4, 5, 400],
  ["мастава", ["мастава", "mastava"], 90, 4, 3.5, 10, 400],
  ["шницель", ["шницель", "schnitzel"], 260, 20, 14, 13, 220],
  ["братвурст", ["братвурст", "bratwurst", "жареная колбаска"], 300, 13, 26, 3, 150, 150],
  ["брецель", ["брецел", "pretzel", "brezel"], 340, 9, 4, 65, 100, 100],
  ["шпецле", ["шпецл", "spaetzle", "spätzle"], 170, 6, 4, 27, 250],
  ["гуляш", ["гуляш", "goulash"], 140, 13, 7, 5, 300],
  ["рататуй", ["рататуй", "ratatouille"], 60, 2, 3, 6, 300],
  ["паэлья", ["паэлья", "paella"], 170, 8, 6, 20, 350],
  ["ризотто", ["ризотто", "risotto"], 170, 5, 6, 23, 300],
  ["карбонара", ["карбонара", "carbonara"], 220, 10, 11, 20, 300],
  ["болоньезе", ["болоньезе", "bolognese"], 190, 11, 8, 18, 300],
  ["тирамису", ["тирамису", "tiramisu"], 300, 5, 18, 28, 110],
  ["штрудель", ["штрудель", "strudel"], 270, 4, 12, 37, 130],
  ["удон", ["удон", "udon"], 140, 5, 3, 23, 400],
  ["соба", ["лапша соба", "соба лапша", "soba noodles"], 130, 5, 2, 22, 350],
  ["пад-тай", ["пад-тай", "пад тай", "pad thai"], 190, 8, 8, 21, 350],
  ["том-ям", ["том-ям", "том ям", "tom yum"], 70, 6, 3.5, 4, 400],
  ["карри", ["карри", "curry"], 150, 9, 9, 9, 350],
  ["димсам", ["димсам", "dim sum", "dimsum"], 200, 9, 8, 22, 240, 30],
  ["бао", ["баоцзы", "bao bun", "паровые булочки бао", "булочка бао"], 240, 9, 8, 32, 180, 90],
  ["кимчи", ["кимчи", "kimchi"], 25, 1.5, 0.5, 4, 100],
  ["бибимбап", ["бибимбап", "bibimbap"], 170, 7, 6, 21, 400],
  ["чизбургер", ["чизбургер", "cheeseburger"], 290, 15, 15, 24, 300, 300],
  ["тако", ["тако с", "tacos", "taco"], 230, 11, 11, 22, 200, 100],
  ["буррито", ["буррито", "burrito"], 230, 11, 10, 25, 320],
  ["кесадилья", ["кесадилья", "quesadilla"], 280, 13, 15, 23, 250],
  ["начос", ["начос", "nachos"], 420, 7, 24, 42, 150],
  ["куриные крылышки", ["крылышк", "chicken wings"], 260, 22, 17, 5, 250],
  ["стрипсы", ["стрипс", "chicken strips"], 270, 20, 13, 16, 150],
  ["щи", ["щи из капусты", "кислые щи", "shchi"], 45, 2.5, 2, 5, 350],
  ["солянка", ["солянк", "solyanka"], 80, 5, 5, 4, 350],
  ["харчо", ["харчо", "kharcho"], 90, 5, 4, 9, 350],
  ["окрошка", ["окрошк", "okroshka"], 60, 3.5, 2.5, 6, 350],
  ["салат цезарь", ["цезарь", "caesar salad"], 180, 10, 13, 6, 250],
  ["греческий салат", ["греческий салат", "greek salad"], 110, 3.5, 8, 5, 250],
  ["винегрет", ["винегрет", "vinaigrette salad"], 110, 2, 6, 12, 200],
  ["селёдка под шубой", ["под шубой", "селедка под шубой", "herring under fur coat"], 180, 6, 13, 10, 200],
  ["омлет", ["омлет", "omelette", "omelet"], 160, 11, 12, 1.5, 150],
  ["яичница", ["яичниц", "fried eggs", "scrambled eggs"], 180, 12, 14, 1, 120],
  ["овсяная каша", ["овсяная каша", "овсянк", "oatmeal"], 100, 3.5, 2, 16, 250],
  ["гречневая каша", ["гречневая каша", "каша гречневая"], 120, 4, 1.5, 21, 250],
  ["рисовая каша", ["рисовая каша", "каша рисовая", "rice porridge"], 110, 2.5, 2, 20, 250],
  ["йогурт", ["йогурт", "yogurt", "yoghurt"], 70, 4, 2.5, 8, 200],
  ["груша", ["груш", "pear"], 57, 0.4, 0.1, 15, 170, 170],
  ["апельсин", ["апельсин", "orange"], 47, 0.9, 0.1, 12, 180, 180],
  ["виноград", ["виноград", "grapes"], 69, 0.7, 0.2, 18, 150],
  ["клубника", ["клубник", "strawberry", "strawberries"], 33, 0.7, 0.3, 8, 150],
  ["огурец", ["огурц", "огурец", "cucumber"], 15, 0.7, 0.1, 3.6, 150],
  ["помидор", ["помидор", "томат", "tomato"], 18, 0.9, 0.2, 3.9, 150],
  ["морковь", ["морков", "carrot"], 41, 0.9, 0.2, 10, 100],
  ["чебурек", ["чебурек", "cheburek", "burek", "borek", "börek", "fried pastry", "жареное тесто с начинкой", "тесто с начинкой"], 290, 9, 16, 27, 200, 100],
  ["пирожки жареные", ["пирожок", "пирожки", "pirozhki", "pizhushki", "piroshki", "pyrizhky", "fried pie", "жареные пирожки"], 270, 7, 12, 34, 160, 80],
  ["беляши", ["беляш", "belyash", "belyashi"], 300, 10, 16, 28, 180, 90],
  ["самса", ["самса", "samsa", "samosa"], 290, 9, 15, 29, 180, 90],
  ["хачапури", ["хачапури", "khachapuri"], 280, 10, 13, 30, 300],
  ["манты", ["манты", "мант", "manti"], 230, 10, 10, 24, 300, 60],
  ["хинкали", ["хинкали", "khinkali"], 230, 10, 9, 26, 300, 75],
  ["оладьи", ["оладьи", "оладья", "oladi", "fritters"], 240, 6, 10, 32, 180, 40],
  ["блины с начинкой", ["блины с начинкой", "блинчики с творогом", "блины с творогом", "stuffed pancakes", "crepes with filling"], 240, 8, 10, 28, 200, 70],
  ["голубцы", ["голубц", "cabbage rolls"], 150, 8, 7, 13, 300],
  ["драники", ["драник", "potato pancakes"], 220, 4, 11, 26, 200, 50],
  ["наггетсы", ["наггетс", "nuggets"], 280, 16, 16, 17, 150],
  ["лазанья", ["лазань", "lasagna"], 200, 11, 9, 18, 300],
  ["рамен", ["рамен", "ramen"], 120, 6, 4, 15, 450],
  ["лагман", ["лагман", "lagman"], 150, 8, 6, 16, 400],
  ["оливье", ["оливье", "olivier"], 190, 5, 15, 9, 200],
  ["круассан", ["круассан", "croissant"], 400, 8, 21, 45, 70, 70],
  ["пончики", ["пончик", "donut", "doughnut"], 400, 6, 20, 48, 120, 60],
  ["чизкейк", ["чизкейк", "cheesecake"], 320, 6, 22, 25, 120],
  ["тесто", ["тесто", "dough", "pastry"], 280, 7, 10, 40, 150],
  ["мука", ["мука", "flour"], 340, 10, 1, 72, 50],
  ["пельмени", ["пельмен", "pelmeni", "dumplings"], 250, 12, 12, 24, 250, 17],
  ["вареники", ["вареник", "vareniki"], 210, 7, 6, 33, 250, 25],
  ["пицца", ["пицц", "pizza"], 266, 11, 10, 33, 300, 100],
  ["борщ", ["борщ", "borscht", "borsch"], 60, 3, 3, 6, 350],
  ["суп", ["суп", "soup"], 55, 3, 2, 6, 350],
  ["курица с рисом", ["курица с рисом", "куриц.*рис"], 160, 14, 4, 17, 350],
  ["курица", ["куриц", "куриная грудка", "куриное филе", "chicken"], 165, 28, 5, 0, 180],
  ["говядина", ["говядин", "стейк", "beef"], 210, 26, 11, 0, 200],
  ["свинина", ["свинин", "pork"], 240, 24, 15, 0, 200],
  ["котлета", ["котлет", "cutlet", "meatball"], 220, 15, 14, 8, 120, 120],
  ["сосиски", ["сосиск", "сардельк", "sausage"], 270, 12, 23, 2, 100, 50],
  ["колбаса", ["колбас", "ветчин", "салями"], 320, 14, 28, 2, 60],
  ["рыба", ["рыб", "лосос", "семг", "тунец", "треск", "форел", "fish", "salmon", "tuna", "fried fish", "жареная рыба"], 160, 22, 7, 0, 180],
  ["яйцо", ["яйц", "egg"], 150, 12, 11, 1, 100, 50],
  ["рис", ["рис", "rice"], 130, 2.5, 0.3, 28, 200],
  ["гречка", ["гречк", "гречнев"], 120, 4, 1, 21, 200],
  ["макароны по-флотски", ["макароны по-флотски", "макарошки с мясом", "макароны с мясом", "макароны с фаршем", "макарошки", "pasta with minced meat", "navy pasta"], 190, 9, 8, 22, 300],
  ["макароны", ["макарон", "паст", "спагетти", "лапш", "pasta"], 150, 5, 1, 30, 250],
  ["картофель", ["картофел", "картошк", "пюре", "potato"], 90, 2, 0.5, 18, 250],
  ["картофель фри", ["фри", "fries"], 320, 3, 15, 41, 150],
  ["хлеб", ["хлеб", "батон", "булочк", "bread"], 250, 8, 3, 48, 60, 30],
  ["чёрный хлеб", ["черный хлеб", "черный хлеб", "ржан"], 210, 7, 1, 42, 60, 30],
  ["сыр", ["сыр", "cheese"], 350, 25, 27, 1, 40],
  ["творог", ["творог", "cottage cheese", "curd"], 120, 16, 5, 3, 150],
  ["молоко", ["молок", "milk"], 60, 3, 3, 5, 250],
  ["кефир", ["кефир", "kefir"], 55, 3, 2, 5, 250],
  ["сметана", ["сметан", "sour cream"], 200, 3, 20, 3, 30],
  ["масло сливочное", ["сливочное масло", "масло сливочное"], 720, 1, 80, 1, 10],
  ["масло растительное", ["растительное масло", "оливковое масло"], 900, 0, 100, 0, 10],
  ["салат", ["салат", "salad"], 40, 1.5, 1, 6, 200],
  ["овощи", ["овощ", "брокколи", "капуст", "перец", "лук", "чеснок"], 35, 1.5, 0.3, 7, 200],
  ["фрукты", ["фрукт", "fruit"], 60, 0.8, 0.3, 14, 180],
  ["бургер", ["бургер", "гамбургер", "burger"], 260, 13, 12, 24, 280, 280],
  ["шаурма", ["шаурм", "донер", "кебаб", "shawarma", "doner", "kebab"], 220, 12, 10, 20, 350],
  ["блины", ["блин", "blini", "pancake", "crepe"], 220, 6, 8, 30, 200, 50],
  ["каша", ["каш", "овсянк", "porridge"], 110, 3.5, 2.5, 18, 250],
  ["мюсли", ["мюсли", "хлопь", "гранол"], 380, 9, 8, 65, 60],
  ["торт", ["торт", "пирожн", "cake"], 360, 5, 18, 45, 120],
  ["печенье", ["печень", "cookie"], 450, 6, 18, 65, 60, 15],
  ["шоколад", ["шоколад", "chocolate"], 540, 6, 32, 55, 40],
  ["конфеты", ["конфет", "candy"], 400, 1, 8, 80, 30],
  ["мороженое", ["морожен", "ice cream"], 210, 3.5, 11, 24, 100],
  ["орехи", ["орех", "миндал", "фундук", "арахис", "nuts"], 600, 20, 50, 15, 30],
  ["сок", ["сок", "juice"], 45, 0.7, 0.2, 10, 250],
  ["газировка", ["кола", "газировк", "cola", "soda", "лимонад"], 42, 0, 0, 10.6, 330],
  ["кофе с молоком", ["латте", "капучино", "кофе с молоком", "latte"], 45, 2, 1.8, 4, 300],
  ["чай", ["чай", "tea"], 2, 0, 0, 0.5, 250],
  ["сахар", ["сахар", "sugar"], 400, 0, 0, 100, 10],
  ["мёд", ["мед", "honey"], 320, 0.3, 0, 82, 20],
  ["майонез", ["майонез", "mayonnaise"], 620, 1, 67, 3, 20],
  ["кетчуп", ["кетчуп", "ketchup"], 110, 1, 0, 26, 20],
  ["суши", ["суши", "ролл", "sushi", "sushi rolls", "maki"], 150, 6, 3, 24, 240, 30],
  ["плов", ["плов", "plov", "pilaf"], 190, 7, 9, 20, 350],
  ["шашлык", ["шашлык"], 230, 24, 14, 1, 250],
  ["блинчики с мясом", ["блинчики с мясом"], 240, 10, 10, 26, 200, 70],
  ["сырники", ["сырник", "syrniki", "cheese pancakes"], 230, 13, 10, 22, 180, 60],
  ["запеканка", ["запеканк", "casserole"], 170, 10, 8, 14, 300],
  ["фарш", ["фарш", "minced meat", "ground meat"], 240, 17, 18, 0, 150],
  ["сливки", ["сливк", "cream"], 200, 2.5, 20, 4, 50],
  ["авокадо", ["авокадо", "avocado"], 160, 2, 15, 9, 100],
  ["банан", ["банан", "banana"], 89, 1.1, 0.3, 23, 120, 120],
  ["яблоко", ["яблок", "apple"], 52, 0.3, 0.2, 14, 180, 180],
  ["сэндвич", ["сэндвич", "бутерброд", "sandwich"], 240, 10, 9, 28, 180],
  ["хот-дог", ["хот-дог", "хот дог", "hot dog"], 290, 10, 16, 26, 200],
  ["пирог", ["пирог", "pie"], 280, 6, 12, 37, 150],
  ["вафли", ["вафл", "waffle"], 300, 6, 12, 42, 120],
  ["попкорн", ["попкорн", "popcorn"], 380, 11, 5, 74, 60],
  ["чипсы", ["чипс", "chips", "crisps"], 530, 6, 34, 52, 60],
  ["вода", ["вода", "water"], 0, 0, 0, 0, 250],
];
const norm = (t) => String(t || "").toLowerCase().replace(/ё/g, "е").replace(/\s+/g, " ").trim();
const round1 = (n) => Math.round(n * 10) / 10;

function findFood(part) {
  let best = null, bestLen = 0;
  for (const f of FOODS) for (const alias of f[1]) {
    const re = new RegExp(alias.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace("\\.\\*", ".*"));
    if (re.test(part) && alias.length > bestLen) { best = f; bestLen = alias.length; }
  }
  return best;
}
function parseGrams(text, food) {
  const t = norm(text);
  const kg = t.match(/(\d+(?:[.,]\d+)?)\s*(?:кг|килограмм)/); if (kg) return parseFloat(kg[1].replace(",", ".")) * 1000;
  const g = t.match(/(\d+(?:[.,]\d+)?)\s*(?:г|гр|грамм|g\b)/); if (g) return parseFloat(g[1].replace(",", "."));
  const ml = t.match(/(\d+(?:[.,]\d+)?)\s*(?:мл|ml)/); if (ml) return parseFloat(ml[1].replace(",", "."));
  const pieces = t.match(/(\d+(?:[.,]\d+)?)\s*(?:шт|штук|пельмен|вареник|котлет|блин|яйц|куск|кусок|ломтик|ролл|сырник)/);
  if (pieces && food?.[7]) return parseFloat(pieces[1].replace(",", ".")) * food[7];
  const base = food?.[7] || food?.[6] || 250;
  if (/полтор/.test(t)) return base * 1.5;
  if (/четверт/.test(t)) return base / 4;
  if (/треть|трети/.test(t)) return base / 3;
  if (/половин|половина|пол-?[а-я]|^пол\s/.test(t)) return base / 2;
  if (/больш/.test(t)) return (food?.[6] || 250) * 1.5;
  if (/маленьк|небольш/.test(t)) return (food?.[6] || 250) * 0.6;
  const num = t.match(/(?:^|\s)(\d{2,4})(?:\s|$)/); if (num) return parseInt(num[1], 10);
  return null;
}
function estimateByWords(raw) {
  const text = String(raw || "").trim().slice(0, 500);
  const t = norm(text);
  if (!t) return { ok: false, error: "Расскажи, что съел, или пришли фото еды." };
  const parts = (/куриц/.test(t) && /рис/.test(t)) || /макарош|макарон.*(?:по-флотски|мяс|фарш)|pasta with minced meat|navy pasta/.test(t) ? [t]
    : t.split(/\s*(?:,|\+|(?<![а-яa-z0-9])(?:и|с|со|and|with)(?![а-яa-z0-9]))\s*/).map((p) => p.trim()).filter(Boolean);
  const items = []; const seen = new Set();
  for (const part of parts.length ? parts : [t]) {
    const food = findFood(part); if (!food || seen.has(food[0])) continue;
    seen.add(food[0]);
    const grams = parseGrams(part, food) || parseGrams(t, food) && parts.length === 1 ? (parseGrams(part, food) || parseGrams(t, food)) : food[6];
    items.push({ name: food[0], grams: Math.round(grams), per100: { kcal: food[2], protein: food[3], fat: food[4], carbs: food[5] }, piece_grams: food[7] || null });
  }
  if (!items.length) {
    const whole = findFood(t);
    if (whole) items.push({ name: whole[0], grams: Math.round(parseGrams(t, whole) || whole[6]), per100: { kcal: whole[2], protein: whole[3], fat: whole[4], carbs: whole[5] }, piece_grams: whole[7] || null });
  }
  if (!items.length) return { ok: false, known_dish: false, error: "Таби не узнал это блюдо по словам. Напиши ингредиенты, например «картофель, фарш, сыр», или введи калории вручную." };
  const totalGrams = items.reduce((s, i) => s + i.grams, 0);
  const sum = (key) => items.reduce((s, i) => s + i.per100[key] * i.grams / 100, 0);
  const per100 = { kcal: Math.round(sum("kcal") / totalGrams * 100), protein: round1(sum("protein") / totalGrams * 100), fat: round1(sum("fat") / totalGrams * 100), carbs: round1(sum("carbs") / totalGrams * 100) };
  const title = items.length === 1 ? items[0].name[0].toUpperCase() + items[0].name.slice(1) : text.slice(0, 80);
  const piece = items.length === 1 && items[0].piece_grams && items[0].piece_grams <= 70 ? items[0].piece_grams : null;
  const options = piece
    ? [5, 10, 15, 20].map((n) => ({ label: `${n} шт · ${n * piece} г`, grams: n * piece }))
    : [0.6, 1, 1.5].map((k) => ({ label: `${k === 0.6 ? "Маленькая" : k === 1 ? "Обычная" : "Большая"} · ${Math.round(totalGrams * k)} г`, grams: Math.round(totalGrams * k) }));
  return {
    ok: true, known_dish: true, source: "own-food-table", title,
    ingredients: items.map((i) => i.name), items, grams: totalGrams, per100,
    kcal: Math.round(sum("kcal")), protein: round1(sum("protein")), fat: round1(sum("fat")), carbs: round1(sum("carbs")),
    portion_options: options,
    note: `Узнал: ${items.map((i) => i.name).join(", ")}. На 100 г ≈ ${per100.kcal} ккал. Порцию оценил примерно в ${totalGrams} г — скажи, сколько примерно съел по весу, и я пересчитаю точнее.`,
  };
}

async function estimateByPhoto(env, body) {
  if (!env.AI) return { ok: false, error: "Vision-модель Workers AI не подключена. Расскажи еду словами — посчитаю по собственной таблице." };
  const data = String(body.image_base64 || "").replace(/^data:[^,]+,/, "");
  if (!data || data.length > 6_000_000) return { ok: false, error: "Фото слишком большое или пустое. Попробуй фото поменьше." };
  let bytes; try { bytes = unb64(data); } catch { return { ok: false, error: "Не смог прочитать фото. Попробуй другое." }; }
  if (bytes.length > 4_500_000) return { ok: false, error: "Фото слишком большое. Попробуй фото поменьше." };
  const prompt = "Look at this photo. Only count clearly edible real food or drink. Logos, illustrations, planets, objects, people and abstract images are NOT food: if there is no clearly edible food or drink, reply exactly: NO_FOOD. "
    + "If there is food, reply with ONLY one line of JSON, no markdown: "
    + '{"dish":"dish name in Russian","ingredients":["ingredient in Russian"],"grams":estimated total portion grams as number}. '
    + "Estimate portion weight from the plate size. Do not invent ingredients you cannot see. "
    + "IMPORTANT: golden half-moon or crescent sealed dough pockets are fried pastry with filling, NOT fish: cheburek/чебурек, burek, pirozhki/пирожки, belyash/беляш, samsa/самса. "
    + "Call it fish only if you clearly see fish shape, skin, fins, tail or flakes. Breaded golden crust alone is not fish. "
    + "If it is a sealed fried dough pocket, dish is «чебурек» (or пирожки/беляш/самса if clearly those) and ingredients are тесто, фарш, лук, масло — never рыба or панировочные сухари. "
    + "Use the exact common dish name when it fits: чебурек, пирожки, беляш, самса, хачапури, пельмени, вареники, манты, хинкали, блины, оладьи, сырники, пицца, бургер, шаурма, хот-дог, суши, плов, борщ, суп, котлета, шашлык, салат, эчпочмак, перемяч, кыстыбый, чак-чак, бешбармак, люля-кебаб, долма, шурпа, шницель, братвурст, брецель, гуляш, паэлья, карбонара, тирамису, удон, пад-тай, том-ям, карри, димсам, бибимбап, чизбургер, тако, буррито, кесадилья, начос, щи, солянка, харчо, окрошка, салат цезарь, винегрет, омлет, яичница, макароны по-флотски.";
  let out;
  try {
    const mime = /^image\/(jpeg|png|webp)$/.test(String(body.mime || "")) ? body.mime : "image/jpeg";
    out = await env.AI.run(VISION_MODEL, {
      messages: [{ role: "system", content: "You identify food in photos for a calorie diary. Answer exactly as instructed." },
        { role: "user", content: prompt }],
      image: `data:${mime};base64,${data}`, max_tokens: 220 });
  } catch (e) {
    return { ok: false, error: "Vision-модель не ответила. Расскажи еду словами — посчитаю по собственной таблице." };
  }
  const rawText = out?.description || out?.response || out?.result?.description || out?.result?.response || "";
  const text = (typeof rawText === "string" ? rawText : JSON.stringify(rawText)).trim();
  if (!text || /NO_FOOD/i.test(text)) return { ok: false, error: "Таби посмотрел на фото, но еды там не разглядел. Попробуй фото тарелки поближе или расскажи словами." };
  let dish = "", ingredients = [], grams = null;
  const m = text.match(/\{[\s\S]*\}/);
  if (m) { try { const j = JSON.parse(m[0]); dish = typeof j.dish === "string" ? j.dish : String(j.dish?.name || ""); ingredients = Array.isArray(j.ingredients) ? j.ingredients.map((x) => typeof x === "string" ? x : String(x?.name || x?.ingredient || "")).filter(Boolean) : []; grams = Number(j.grams) || null; } catch {} }
  if (!ingredients.length && !grams) return { ok: false, error: "Таби посмотрел на фото, но еды там не разглядел. Попробуй фото тарелки поближе или расскажи словами." };
  // Жареное тесто с начинкой модель иногда называет рыбой. Если сказала
  // «рыба», перепроверяем одним уточняющим вопросом по тому же фото.
  if (/рыб|fish/i.test(dish)) {
    const ingText = ingredients.join(", ").toLowerCase();
    if (/тесто|dough|pastry|фарш|начинк/.test(ingText)) {
      dish = "чебурек"; ingredients = ["тесто", "фарш", "лук", "масло"];
    } else {
      try {
        const mime2 = /^image\/(jpeg|png|webp)$/.test(String(body.mime || "")) ? body.mime : "image/jpeg";
        const out2 = await env.AI.run(VISION_MODEL, {
          messages: [{ role: "system", content: "You classify one food photo. Answer exactly as instructed." },
            { role: "user", content: "Look carefully. Is the main item (A) a sealed fried dough pocket with filling, like cheburek/burek/pirozhki/belyash/samsa — golden half-moon or crescent dough with sealed edges, or (B) actual fried fish with visible fish shape, skin, fins, tail or flakes? "
              + 'Reply with ONLY one line of JSON: {"dish":"чебурек"} for A (or пирожки/беляш/самса if clearly those), {"dish":"жареная рыба"} for B.' }],
          image: `data:${mime2};base64,${data}`, max_tokens: 60 });
        const raw2 = out2?.description || out2?.response || out2?.result?.description || out2?.result?.response || "";
        const m2 = String(raw2).match(/\{[\s\S]*\}/);
        const dish2 = m2 ? String(JSON.parse(m2[0]).dish || "") : "";
        if (/чебурек|пирож|беляш|самса|тесто/i.test(dish2)) {
          dish = dish2.toLowerCase(); ingredients = ["тесто", "фарш", "лук", "масло"];
        }
      } catch {}
    }
  }
  const query = [dish, ...ingredients].filter(Boolean).join(", ") || text.slice(0, 200);
  // Если само блюдо есть в таблице, считаем по нему одному, а ингредиенты
  // только показываем: иначе сыр и овощи посчитаются второй раз поверх пиццы.
  let est = dish ? estimateByWords(dish) : { ok: false };
  if (!est.ok) {
    // Неизвестное название, но по ингредиентам видно тесто с начинкой:
    // это жареные пирожки/чебуреки, а не сумма сырых ингредиентов.
    const ing = ingredients.join(", ").toLowerCase();
    if (/мука|тесто|flour|dough|pastry/.test(ing) && /картоф|potato|фарш|мяс|meat|сыр|cheese|творог|капуст|cabbage|гриб|mushroom/.test(ing)) {
      dish = /фарш|мяс|meat/.test(ing) ? "чебурек" : "пирожки жареные";
      est = estimateByWords(dish);
    }
  }
  if (!est.ok) est = estimateByWords(ingredients.join(", ") || query);
  if (est.ok && ingredients.length) est.ingredients = ingredients;
  if (!est.ok) return { ok: false, vision_text: text.slice(0, 300), error: `Таби увидел на фото: ${query}. Но в собственной таблице такого нет — напиши ингредиенты словами или введи калории вручную.` };
  if (grams && grams >= 20 && grams <= 2000) {
    const k = grams / est.grams;
    est.grams = Math.round(grams);
    est.kcal = Math.round(est.kcal * k); est.protein = round1(est.protein * k); est.fat = round1(est.fat * k); est.carbs = round1(est.carbs * k);
    est.portion_options = [0.6, 1, 1.5].map((f) => ({ label: `${f === 0.6 ? "Маленькая" : f === 1 ? "Обычная" : "Большая"} · ${Math.round(est.grams * f)} г`, grams: Math.round(est.grams * f) }));
  }
  est.source = "workers-ai-vision+own-food-table";
  est.vision_model = VISION_MODEL;
  if (dish && est.items.length > 1) est.title = dish[0].toUpperCase() + dish.slice(1);
  est.note = `Посмотрел фото и узнал: ${est.ingredients.join(", ")}. На 100 г ≈ ${est.per100.kcal} ккал, порцию оценил примерно в ${est.grams} г. Скажи, сколько примерно съел по весу, и я пересчитаю точнее.`;
  return est;
}

const MEALS = ["breakfast", "lunch", "dinner", "snack"];
const validDate = (d) => /^\d{4}-\d{2}-\d{2}$/.test(String(d || ""));
function cleanEntry(body) {
  const num = (v, max) => Math.min(max, Math.max(0, Number(v) || 0));
  return {
    title: String(body.title || "").trim().slice(0, 120),
    meal: MEALS.includes(body.meal) ? body.meal : "snack",
    entry_date: validDate(body.entry_date) ? body.entry_date : new Date().toISOString().slice(0, 10),
    grams: Math.round(num(body.grams, 5000)) || null,
    kcal: Math.round(num(body.kcal, 10000)),
    protein: round1(num(body.protein, 1000)), fat: round1(num(body.fat, 1000)), carbs: round1(num(body.carbs, 1000)),
    source: ["words", "photo", "manual", "frequent"].includes(body.source) ? body.source : "manual",
  };
}

async function handle(request, env) {
  const url = new URL(request.url); const path = url.pathname;
  if (!path.startsWith("/api/")) {
    const embedded = EMBEDDED_ASSETS && (EMBEDDED_ASSETS[path] || (path === "/" ? EMBEDDED_ASSETS["/index.html"] : null));
    if (embedded) return new Response(embedded.b64 ? unb64(embedded.b64) : embedded.body, { headers: { "content-type": embedded.type, "cache-control": "no-cache" } });
    if (!env.ASSETS) return err(404, "Не найдено");
    const res = await env.ASSETS.fetch(request);
    const types = { "/": "text/html; charset=utf-8", "/index.html": "text/html; charset=utf-8", "/app.js": "text/javascript; charset=utf-8",
      "/sw.js": "text/javascript; charset=utf-8", "/style.css": "text/css; charset=utf-8",
      "/manifest.webmanifest": "application/manifest+json; charset=utf-8", "/tabi-logo.webp": "image/webp" };
    const type = types[path]; if (!type) return res;
    const headers = new Headers(res.headers); headers.set("content-type", type);
    if (path === "/" || /\.(html|js|css)$/.test(path)) headers.set("cache-control", "no-cache");
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
  }
  if (path === "/api/health") return json({ ok: true, service: "tabi-calories", app: "Tabi Calories",
    estimate_words: "own-food-table", estimate_photo: env.AI ? `workers-ai-vision:${VISION_MODEL}+own-food-table` : "unavailable",
    db: Boolean(env.DB), frontend: "https://tabigat-studio.github.io/tabi-calories/", api: "https://tabi-calories.mrmalyuskinyt.workers.dev" });
  if (!env.DB) return err(503, "База D1 ещё не подключена");
  const body = ["POST", "PATCH", "PUT"].includes(request.method) ? await request.json().catch(() => ({})) : {};

  if (path === "/api/auth/register" && request.method === "POST") {
    const email = String(body.email || "").trim().toLowerCase();
    const name = String(body.display_name || "").trim().slice(0, 60);
    const password = String(body.password || "");
    if (!validEmail(email)) return err(400, "Некорректная почта");
    if (!name) return err(400, "Укажи имя");
    if (password.length < 10) return err(400, "Пароль минимум 10 символов");
    if (await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first()) return err(409, "Аккаунт с этой почтой уже есть");
    const { hash, salt } = await hashPassword(password);
    const role = env.OWNER_EMAIL && email === String(env.OWNER_EMAIL).toLowerCase() ? "owner" : "user";
    const id = uid();
    await env.DB.prepare("INSERT INTO users (id,email,display_name,password_hash,password_salt,role) VALUES (?,?,?,?,?,?)").bind(id, email, name, hash, salt, role).run();
    await env.DB.prepare("INSERT INTO food_goals (user_id,daily_kcal) VALUES (?,2000)").bind(id).run();
    await audit(env, id, "register", email);
    const sess = await startSession(request, env, id);
    return json({ ok: true, user: { id, email, display_name: name, role, status: "active" }, token: sess.token }, 201, { "set-cookie": sess.cookie });
  }
  if (path === "/api/auth/login" && request.method === "POST") {
    const email = String(body.email || "").trim().toLowerCase();
    const user = await env.DB.prepare("SELECT * FROM users WHERE email=?").bind(email).first();
    const { hash } = await hashPassword(String(body.password || ""), user?.password_salt);
    if (!user || !timingSafeEqual(hash, user.password_hash)) return err(401, "Неверная почта или пароль");
    if (user.status === "banned") return err(403, "Аккаунт заблокирован модерацией");
    await env.DB.prepare("UPDATE users SET last_login_at=? WHERE id=?").bind(nowIso(), user.id).run();
    const sess = await startSession(request, env, user.id);
    return json({ ok: true, user: publicUser(user), token: sess.token }, 200, { "set-cookie": sess.cookie });
  }
  if (path === "/api/auth/logout" && request.method === "POST") {
    const token = requestToken(request);
    if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256Hex(token)).run();
    return json({ ok: true }, 200, { "set-cookie": sessionCookie(request, "", 0) });
  }

  const user = await currentUser(request, env);
  if (!user) return err(401, "Нужен вход в аккаунт");
  if (user.status === "banned") return err(403, "Аккаунт заблокирован модерацией");
  if (path === "/api/me") {
    // Скользящее продление: активный пользователь не вылетает из аккаунта.
    const days = Math.min(90, Math.max(1, parseInt(env.SESSION_DAYS || "30", 10) || 30));
    const token = requestToken(request);
    if (token) await env.DB.prepare("UPDATE sessions SET expires_at=? WHERE token_hash=?")
      .bind(new Date(Date.now() + days * 86400000).toISOString(), await sha256Hex(token)).run().catch(() => {});
    return json({ ok: true, user: publicUser(user) }, 200, token ? { "set-cookie": sessionCookie(request, token, days * 86400) } : {});
  }

  if (path === "/api/estimate" && request.method === "POST") {
    const est = estimateByWords(body.text);
    return est.ok ? json({ ok: true, estimate: est }) : json({ ok: false, error: est.error }, 200);
  }
  if (path === "/api/estimate/photo" && request.method === "POST") {
    const today = new Date().toISOString().slice(0, 10);
    if (user.role !== "owner") {
      const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE actor_user_id=? AND action='photo_estimate' AND substr(created_at,1,10)=?").bind(user.id, today).first();
      if ((row?.n || 0) >= 20) return err(429, "Лимит фото на сегодня исчерпан. Расскажи еду словами.");
    }
    const est = await estimateByPhoto(env, body);
    await audit(env, user.id, "photo_estimate", est.ok ? est.title : "no-food");
    return est.ok ? json({ ok: true, estimate: est }) : json({ ok: false, error: est.error, vision_text: est.vision_text || null }, 200);
  }

  if (path === "/api/day" && request.method === "GET") {
    const date = validDate(url.searchParams.get("date")) ? url.searchParams.get("date") : new Date().toISOString().slice(0, 10);
    const entries = (await env.DB.prepare("SELECT * FROM food_entries WHERE user_id=? AND entry_date=? ORDER BY created_at").bind(user.id, date).all()).results;
    const goalRow = await env.DB.prepare("SELECT daily_kcal FROM food_goals WHERE user_id=?").bind(user.id).first();
    const weekStart = new Date(date + "T12:00:00Z"); weekStart.setUTCDate(weekStart.getUTCDate() - 6);
    const week = (await env.DB.prepare(
      "SELECT entry_date, SUM(kcal) AS kcal FROM food_entries WHERE user_id=? AND entry_date>=? AND entry_date<=? GROUP BY entry_date"
    ).bind(user.id, weekStart.toISOString().slice(0, 10), date).all()).results;
    const frequent = (await env.DB.prepare(
      `SELECT title, meal, grams, kcal, protein, fat, carbs, COUNT(*) AS times FROM food_entries
       WHERE user_id=? GROUP BY lower(title), kcal ORDER BY times DESC, MAX(created_at) DESC LIMIT 8`
    ).bind(user.id).all()).results;
    return json({ ok: true, date, goal: goalRow?.daily_kcal || 2000, entries, week, frequent });
  }
  if (path === "/api/entries" && request.method === "POST") {
    const e = cleanEntry(body);
    if (!e.title) return err(400, "Укажи название еды");
    const id = uid();
    await env.DB.prepare(`INSERT INTO food_entries (id,user_id,title,meal,entry_date,grams,kcal,protein,fat,carbs,source)
      VALUES (?,?,?,?,?,?,?,?,?,?,?)`).bind(id, user.id, e.title, e.meal, e.entry_date, e.grams, e.kcal, e.protein, e.fat, e.carbs, e.source).run();
    return json({ ok: true, id, entry: { id, ...e } }, 201);
  }
  const del = path.match(/^\/api\/entries\/([\w-]+)$/);
  if (del && request.method === "DELETE") {
    const r = await env.DB.prepare("DELETE FROM food_entries WHERE id=? AND user_id=?").bind(del[1], user.id).run();
    return r.meta?.changes ? json({ ok: true }) : err(404, "Запись не найдена");
  }
  if (path === "/api/goal" && request.method === "POST") {
    const goal = Math.round(Number(body.daily_kcal) || 0);
    if (goal < 800 || goal > 6000) return err(400, "Цель должна быть от 800 до 6000 ккал");
    await env.DB.prepare("INSERT INTO food_goals (user_id,daily_kcal,updated_at) VALUES (?,?,?) ON CONFLICT(user_id) DO UPDATE SET daily_kcal=excluded.daily_kcal, updated_at=excluded.updated_at")
      .bind(user.id, goal, nowIso()).run();
    return json({ ok: true, goal });
  }
  return err(404, "Не найдено");
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url); const origin = request.headers.get("origin");
      if (url.pathname.startsWith("/api/") && origin && origin !== url.origin && origin !== PAGES_ORIGIN)
        return err(403, "Этот адрес не разрешён для Tabi Calories API");
      if (url.pathname.startsWith("/api/") && request.method === "OPTIONS") {
        if (origin !== PAGES_ORIGIN) return err(403, "Этот адрес не разрешён для Tabi Calories API");
        return withCors(request, new Response(null, { status: 204 }));
      }
      return withCors(request, await handle(request, env));
    } catch (error) {
      console.error("tabi_calories_error", String(error?.stack || error));
      return withCors(request, err(500, "Внутренняя ошибка Tabi Calories, попробуй ещё раз"));
    }
  },
};
