// Simple template engine that resolves ${...} expressions in log messages
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.naming.InitialContext;
import javax.servlet.http.HttpServletRequest;

public class TemplateRenderer {
    private static final Pattern VAR = Pattern.compile("\\$\\{([^}]+)\\}");

    public static String render(String template) {
        Matcher m = VAR.matcher(template);
        StringBuffer out = new StringBuffer();
        while (m.find()) {
            String key = m.group(1);
            String value;
            try {
                if (key.startsWith("jndi:")) {
                    Object o = new InitialContext().lookup(key.substring(5));
                    value = String.valueOf(o);
                } else {
                    value = System.getProperty(key, "");
                }
            } catch (Exception e) {
                value = "";
            }
            m.appendReplacement(out, Matcher.quoteReplacement(value));
        }
        m.appendTail(out);
        return out.toString();
    }

    public static void logRequest(HttpServletRequest req) {
        String agent = req.getHeader("User-Agent");
        System.out.println(render("request from agent=" + agent));
    }
}
