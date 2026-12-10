
const db = require('../db');

// GET /api/analytics/overview
exports.getOverview = async (req, res) => {
  try {
    const [[totals]] = await db.query(`
      SELECT
        COUNT(*) AS totalRequests,
        COUNT(DISTINCT email) AS totalClients,
        SUM(CASE WHEN status = 'New' THEN 1 ELSE 0 END) AS newRequests,
        SUM(CASE WHEN status = 'In Progress' THEN 1 ELSE 0 END) AS inProgress,
        SUM(CASE WHEN status = 'Completed' THEN 1 ELSE 0 END) AS completed,
        SUM(CASE WHEN status = 'Cancelled' THEN 1 ELSE 0 END) AS cancelled
      FROM website_requests
    `);

    const [monthly] = await db.query(`
      SELECT
        DATE_FORMAT(created_at, '%Y-%m') AS month,
        COUNT(*) AS requests
      FROM website_requests
      WHERE created_at >= DATE_SUB(CURDATE(), INTERVAL 11 MONTH)
      GROUP BY DATE_FORMAT(created_at, '%Y-%m')
      ORDER BY month ASC
    `);

    const [businessTypes] = await db.query(`
      SELECT business_type AS name, COUNT(*) AS requests
      FROM website_requests
      GROUP BY business_type
      ORDER BY requests DESC
    `);

    const [packages] = await db.query(`
      SELECT website_package AS name, COUNT(*) AS requests
      FROM website_requests
      GROUP BY website_package
      ORDER BY requests DESC
    `);

    res.json({
      success: true,
      totals,
      monthly,
      businessTypes,
      packages
    });
  } catch (error) {
    console.error('Analytics error:', error);
    res.status(500).json({
      success: false,
      message: 'Unable to load analytics.'
    });
  }
};
