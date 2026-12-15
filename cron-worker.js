
export default {
  async scheduled(controller, env, ctx) {
    if (!env.DB) {
      console.error("Не подключена база D1 с binding DB");
      return;
    }

    const now = Date.now();

    const result = await env.DB.prepare(`
      SELECT symbol, price, last_auto_at, auto_interval_hours
      FROM assets
      WHERE auto_enabled = 1
    `).all();

    const assets = result.results || [];

    for (const asset of assets) {
      const intervalHours = Math.max(
        1,
        Math.min(2, Number(asset.auto_interval_hours) || 1)
      );

      const interval = intervalHours * 60 * 60 * 1000;
      const lastUpdate = Number(asset.last_auto_at || 0);

      if (now - lastUpdate < interval) continue;

      const oldPrice = Number(asset.price);

      if (!Number.isFinite(oldPrice) || oldPrice <= 0) continue;

      // Независимое случайное движение каждого актива: от -0,6% до +0,6%.
      const movement = Math.random() * 0.012 - 0.006;
      const newPrice = Math.max(0.000001, oldPrice * (1 + movement));
      const change = ((newPrice - oldPrice) / oldPrice) * 100;

      await env.DB.prepare(`
        UPDATE assets
        SET previous_price = price,
            price = ?,
            change_pct = ?,
            last_auto_at = ?
        WHERE symbol = ?
          AND auto_enabled = 1
          AND last_auto_at = ?
      `).bind(
        newPrice,
        change,
        now,
        asset.symbol,
        lastUpdate
      ).run();
    }

    console.log("Автоматическое обновление цен завершено");
  }
};
