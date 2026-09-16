import java.io.ObjectInputStream;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.sql.Statement;

class Vulnerable {
  void run(HttpServletRequest request, HttpServletResponse response, Statement stmt) throws Exception {
    Runtime.getRuntime().exec(request.getParameter("cmd"));
    new ObjectInputStream(request.getInputStream());
    stmt.executeQuery("SELECT * FROM t WHERE id=" + request.getParameter("id"));
    response.sendRedirect(request.getParameter("next"));
  }
}
