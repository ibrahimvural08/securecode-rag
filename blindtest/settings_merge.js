// Kullanıcı ayarlarını varsayılanlarla birleştirme
const defaults = { theme: "light", notifications: { email: true } };

function deepMerge(target, source) {
  for (const key in source) {
    if (typeof source[key] === "object" && source[key] !== null) {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

function updateSettings(req, res) {
  const settings = deepMerge({}, defaults);
  deepMerge(settings, req.body);
  res.json(settings);
}

module.exports = { updateSettings };
