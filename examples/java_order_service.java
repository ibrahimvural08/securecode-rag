// Sipariş servisi (test örneği)
import java.io.*;
import java.sql.*;
import javax.servlet.http.*;

public class OrderService extends HttpServlet {
    private Connection db;

    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        try (ObjectInputStream in = new ObjectInputStream(req.getInputStream())) {
            Order order = (Order) in.readObject();
            int qty = order.quantity;
            int total = qty * order.unitPrice;
            if (total > getBalance(req.getParameter("userId"))) {
                resp.sendError(402);
                return;
            }
            Statement st = db.createStatement();
            st.executeUpdate("UPDATE accounts SET balance = balance - " + total +
                             " WHERE user_id = '" + req.getParameter("userId") + "'");
            resp.getWriter().print("<p>Sipariş alındı: " + order.note + "</p>");
        } catch (Exception e) {
            e.printStackTrace(resp.getWriter());
        }
    }

    private int getBalance(String userId) throws SQLException {
        PreparedStatement ps = db.prepareStatement("SELECT balance FROM accounts WHERE user_id = ?");
        ps.setString(1, userId);
        ResultSet rs = ps.executeQuery();
        return rs.next() ? rs.getInt(1) : 0;
    }
}

class Order implements Serializable {
    int quantity;
    int unitPrice;
    String note;
}
