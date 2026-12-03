/*

   Derby - Class org.apache.derbyTesting.unitTests.junit.LDAPAuthenticationSchemeImplTest

   Licensed to the Apache Software Foundation (ASF) under one or more
   contributor license agreements.  See the NOTICE file distributed with
   this work for additional information regarding copyright ownership.
   The ASF licenses this file to You under the Apache License, Version 2.0
   (the "License"); you may not use this file except in compliance with
   the License.  You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.

*/

package org.apache.derbyTesting.unitTests.junit;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Hashtable;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import javax.naming.AuthenticationException;
import javax.naming.Context;
import javax.naming.InvalidNameException;
import javax.naming.Name;
import javax.naming.NameParser;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.InvalidSearchFilterException;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.naming.ldap.LdapName;
import javax.naming.spi.InitialContextFactory;
import junit.framework.Test;
import org.apache.derby.impl.jdbc.authentication.JNDIAuthenticationService;
import org.apache.derby.impl.jdbc.authentication.LDAPAuthenticationSchemeImpl;
import org.apache.derbyTesting.junit.BaseTestCase;
import org.apache.derbyTesting.junit.BaseTestSuite;
import org.apache.derbyTesting.junit.SecurityManagerSetup;

/**
 * <p>
 * Tests for the LDAP authentication scheme which do not need a real LDAP
 * server. The scheme is pointed (through java.naming.factory.initial) at a
 * small in-memory directory which evaluates RFC 2254 search filters the way
 * an LDAP server does, and which records the last search filter it received.
 * </p>
 *
 * <p>
 * These are regression tests for DERBY-7147 (CVE-2022-46337): the user name
 * must be escaped before it is spliced into the LDAP search filter, so that
 * a cleverly devised user name cannot change the meaning of the filter and
 * be authenticated as a different directory entry.
 * </p>
 */
public class LDAPAuthenticationSchemeImplTest extends BaseTestCase {

    private static final String SEARCH_BASE = "o=derbytest";

    /**
     * Supported search filter configurations: the value of
     * derby.authentication.ldap.searchFilter (null means not set), and the
     * text the scheme is expected to put before and after the user name.
     */
    private static final String[][] SEARCH_FILTER_CONFIGS = {
        { null,
          "(&(objectClass=inetOrgPerson)(uid=", "))" },
        { "(&(objectClass=inetOrgPerson)(uid=%USERNAME%))",
          "(&(objectClass=inetOrgPerson)(uid=", "))" },
        { "objectClass=person",
          "(&(objectClass=person)(objectClass=inetOrgPerson)(uid=", "))" },
    };

    /** The last search filter seen by the fake directory. */
    private static String lastSearchFilter;

    /** The fake directory. */
    private static final List<DirectoryEntry> DIRECTORY =
        Arrays.asList(new DirectoryEntry[] {
            new DirectoryEntry("charlie", "Charlie", "Brown", "charliePwd"),
            new DirectoryEntry("kathy", "Kathy", "Saunders", "kathyS"),
        });

    public LDAPAuthenticationSchemeImplTest(String name) {
        super(name);
    }

    public static Test suite() {
        // The fake JNDI provider is test code loaded by the JNDI framework;
        // run without a security manager so that only the search filter
        // handling of the scheme is being tested.
        return SecurityManagerSetup.noSecurityManager(
            new BaseTestSuite(LDAPAuthenticationSchemeImplTest.class,
                              "LDAPAuthenticationSchemeImplTest"));
    }

    ///////////////////////////////////////////////////////////////////////
    //
    // TESTS
    //
    ///////////////////////////////////////////////////////////////////////

    /**
     * Sanity check of the fake directory: valid users can log in, wrong
     * passwords and unknown users cannot.
     */
    public void testValidUsers() throws SQLException {
        for (int i = 0; i < SEARCH_FILTER_CONFIGS.length; i++) {
            String[] config = SEARCH_FILTER_CONFIGS[i];
            LDAPAuthenticationSchemeImpl scheme = newScheme(config[0]);

            assertTrue(authenticate(scheme, "charlie", "charliePwd"));
            assertEquals(config[1] + "charlie" + config[2], lastSearchFilter);
            assertTrue(authenticate(scheme, "kathy", "kathyS"));
            assertEquals(config[1] + "kathy" + config[2], lastSearchFilter);

            assertFalse(authenticate(scheme, "charlie", "kathyS"));
            assertFalse(authenticate(scheme, "kathy", "charliePwd"));
            assertFalse(authenticate(scheme, "nosuchuser", "charliePwd"));
        }
    }

    /**
     * A wildcard in the user name must not match the entry of another user.
     */
    public void testWildcardInjection() throws SQLException {
        assertNotAuthenticated("charl*", "charliePwd", "charl\\2a");
        assertNotAuthenticated("*ie", "charliePwd", "\\2aie");
        assertNotAuthenticated("k*y", "kathyS", "k\\2ay");
    }

    /**
     * Parentheses in the user name must not change the structure of the
     * search filter.
     */
    public void testFilterStructureInjection() throws SQLException {
        assertNotAuthenticated("charlie)(objectClass=*", "charliePwd",
                               "charlie\\29\\28objectClass=\\2a");
        assertNotAuthenticated("*)(uid=kathy", "kathyS",
                               "\\2a\\29\\28uid=kathy");
    }

    /**
     * A backslash in the user name must not introduce an escape sequence
     * into the search filter.
     */
    public void testEscapeSequenceInjection() throws SQLException {
        // \63 is the RFC 2254 escape sequence for 'c'
        assertNotAuthenticated("\\63harlie", "charliePwd", "\\5c63harlie");
        assertNotAuthenticated("charlie\\", "charliePwd", "charlie\\5c");
    }

    /**
     * A NUL character in the user name must be escaped.
     */
    public void testNulInjection() throws SQLException {
        assertNotAuthenticated("charlie" + '\0', "charliePwd", "charlie\\00");
    }

    /**
     * All the special characters of RFC 2254 are escaped, other characters
     * are passed on unchanged.
     */
    public void testAllSpecialCharacters() throws SQLException {
        assertNotAuthenticated("a\\b*c(d)e" + '\0' + "f=g&h|i!j",
                               "charliePwd",
                               "a\\5cb\\2ac\\28d\\29e\\00f=g&h|i!j");
    }

    ///////////////////////////////////////////////////////////////////////
    //
    // HELPERS
    //
    ///////////////////////////////////////////////////////////////////////

    /**
     * Check, for every search filter configuration, that the user is not
     * authenticated and that the user name was escaped in the search filter
     * sent to the directory.
     */
    private static void assertNotAuthenticated(
            String user, String password, String escapedUser)
            throws SQLException {
        for (int i = 0; i < SEARCH_FILTER_CONFIGS.length; i++) {
            String[] config = SEARCH_FILTER_CONFIGS[i];
            LDAPAuthenticationSchemeImpl scheme = newScheme(config[0]);

            assertFalse("LDAP injection: user name [" + user +
                        "] was authenticated with search filter property [" +
                        config[0] + "]",
                        authenticate(scheme, user, password));
            assertEquals(config[1] + escapedUser + config[2],
                         lastSearchFilter);
        }
    }

    private static boolean authenticate(LDAPAuthenticationSchemeImpl scheme,
                                        String user, String password)
            throws SQLException {
        lastSearchFilter = null;
        return scheme.authenticateUser(user, password, null, new Properties());
    }

    /**
     * Create an LDAP authentication scheme which talks to the fake directory.
     *
     * @param searchFilter value of derby.authentication.ldap.searchFilter,
     *                     or null if it should not be set
     */
    private static LDAPAuthenticationSchemeImpl newScheme(String searchFilter) {
        Properties serviceProperties = new Properties();
        serviceProperties.setProperty(
            "derby.authentication.ldap.searchBase", SEARCH_BASE);
        if (searchFilter != null) {
            serviceProperties.setProperty(
                "derby.authentication.ldap.searchFilter", searchFilter);
        }

        Properties dbProperties = new Properties();
        dbProperties.setProperty(Context.INITIAL_CONTEXT_FACTORY,
                                 FakeLDAPContextFactory.class.getName());
        dbProperties.setProperty(Context.PROVIDER_URL,
                                 "ldap://fake.ldap.server.invalid:389");

        return new LDAPAuthenticationSchemeImpl(
            new FakeAuthenticationService(serviceProperties), dbProperties);
    }

    private static LdapName ldapName(String name) {
        try {
            return new LdapName(name);
        } catch (InvalidNameException ine) {
            throw new IllegalArgumentException(ine.toString());
        }
    }

    ///////////////////////////////////////////////////////////////////////
    //
    // FAKE LDAP DIRECTORY
    //
    ///////////////////////////////////////////////////////////////////////

    /**
     * Authentication service which serves the Derby properties of the
     * LDAP authentication scheme from a fixed set of properties.
     */
    private static final class FakeAuthenticationService
            extends JNDIAuthenticationService {
        private final Properties properties;

        FakeAuthenticationService(Properties properties) {
            this.properties = properties;
        }

        public String getProperty(String key) {
            return properties.getProperty(key);
        }
    }

    /** An inetOrgPerson entry in the fake directory. */
    private static final class DirectoryEntry {
        final LdapName dn;
        final String password;
        final Map<String, List<String>> attributes =
            new HashMap<String, List<String>>();

        DirectoryEntry(String uid, String cn, String sn, String password) {
            this.dn = ldapName("uid=" + uid + ",ou=People," + SEARCH_BASE);
            this.password = password;
            attributes.put("objectclass", Arrays.asList(new String[] {
                "top", "person", "organizationalPerson", "inetOrgPerson" }));
            attributes.put("uid", Arrays.asList(new String[] { uid }));
            attributes.put("cn", Arrays.asList(new String[] { cn }));
            attributes.put("sn", Arrays.asList(new String[] { sn }));
        }
    }

    /**
     * JNDI initial context factory for the fake directory. Simple binds are
     * checked against the entries of the directory.
     */
    public static final class FakeLDAPContextFactory
            implements InitialContextFactory {

        public Context getInitialContext(Hashtable<?, ?> environment)
                throws NamingException {
            Object principal = environment.get(Context.SECURITY_PRINCIPAL);
            if (principal != null) {
                Object credentials =
                    environment.get(Context.SECURITY_CREDENTIALS);
                LdapName bindDN = new LdapName(principal.toString());
                DirectoryEntry entry = null;
                for (Iterator<DirectoryEntry> it = DIRECTORY.iterator();
                         it.hasNext(); ) {
                    DirectoryEntry e = it.next();
                    if (e.dn.equals(bindDN)) {
                        entry = e;
                    }
                }
                if (entry == null || credentials == null ||
                        !entry.password.equals(credentials.toString())) {
                    throw new AuthenticationException(
                        "[LDAP: error code 49 - Invalid Credentials]");
                }
            }
            return new FakeLDAPDirContext();
        }
    }

    /**
     * Directory context of the fake directory. Only the operations used by
     * the LDAP authentication scheme are implemented.
     */
    private static final class FakeLDAPDirContext extends InitialDirContext {

        FakeLDAPDirContext() throws NamingException {
            super(true);
        }

        public NamingEnumeration<SearchResult> search(
                String name, String filter, SearchControls cons)
                throws NamingException {
            lastSearchFilter = filter;
            LdapName base = new LdapName(name);
            List<SearchResult> results = new ArrayList<SearchResult>();
            for (Iterator<DirectoryEntry> it = DIRECTORY.iterator();
                     it.hasNext(); ) {
                DirectoryEntry e = it.next();
                if (e.dn.startsWith(base) &&
                        FilterMatcher.matches(filter, e.attributes)) {
                    results.add(new SearchResult(
                        e.dn.getSuffix(base.size()).toString(),
                        null, new BasicAttributes(true)));
                }
            }
            return new SearchResults(results);
        }

        public NameParser getNameParser(String name) {
            return new NameParser() {
                public Name parse(String n) throws NamingException {
                    return new LdapName(n);
                }
            };
        }
    }

    /** Search results of the fake directory. */
    private static final class SearchResults
            implements NamingEnumeration<SearchResult> {
        private final Iterator<SearchResult> results;

        SearchResults(List<SearchResult> results) {
            this.results = results.iterator();
        }

        public boolean hasMore() { return results.hasNext(); }
        public SearchResult next() { return results.next(); }
        public boolean hasMoreElements() { return results.hasNext(); }
        public SearchResult nextElement() { return results.next(); }
        public void close() { }
    }

    /**
     * Evaluates an RFC 2254 search filter against the attributes of an
     * entry. Supports and, or, not, equality, presence and substring
     * filters, and the \XX escape sequences in assertion values. Matching
     * is case insensitive.
     */
    private static final class FilterMatcher {
        private final String filter;
        private final Map<String, List<String>> attributes;
        private int pos;

        private FilterMatcher(String filter,
                              Map<String, List<String>> attributes) {
            this.filter = filter;
            this.attributes = attributes;
        }

        static boolean matches(String filter,
                               Map<String, List<String>> attributes)
                throws InvalidSearchFilterException {
            FilterMatcher matcher = new FilterMatcher(filter, attributes);
            boolean result = matcher.parseFilter();
            if (matcher.pos != filter.length()) {
                throw matcher.error("unexpected characters after filter");
            }
            return result;
        }

        private boolean parseFilter() throws InvalidSearchFilterException {
            expect('(');
            boolean result;
            char c = peek();
            if (c == '&' || c == '|') {
                pos++;
                boolean and = (c == '&');
                result = and;
                int count = 0;
                while (peek() == '(') {
                    boolean sub = parseFilter();
                    result = and ? (result && sub) : (result || sub);
                    count++;
                }
                if (count == 0) {
                    throw error("empty filter list");
                }
            } else if (c == '!') {
                pos++;
                result = !parseFilter();
            } else {
                result = parseItem();
            }
            expect(')');
            return result;
        }

        private boolean parseItem() throws InvalidSearchFilterException {
            int start = pos;
            while (peek() != '=') {
                char c = filter.charAt(pos++);
                if (!Character.isLetterOrDigit(c) && c != '-' && c != ';') {
                    throw error("invalid attribute description");
                }
            }
            if (pos == start) {
                throw error("missing attribute description");
            }
            String attribute =
                filter.substring(start, pos).toLowerCase(Locale.ENGLISH);
            pos++; // skip '='

            // the assertion value, split at the unescaped '*' characters
            List<String> pieces = new ArrayList<String>();
            StringBuilder piece = new StringBuilder();
            while (peek() != ')') {
                char c = filter.charAt(pos++);
                if (c == '*') {
                    pieces.add(piece.toString());
                    piece.setLength(0);
                } else if (c == '(') {
                    throw error("unescaped '(' in assertion value");
                } else if (c == '\\') {
                    int high = hexDigit();
                    int low = hexDigit();
                    piece.append((char) (high * 16 + low));
                } else {
                    piece.append(c);
                }
            }
            pieces.add(piece.toString());

            List<String> values = attributes.get(attribute);
            if (values == null) {
                return false;
            }
            for (Iterator<String> it = values.iterator(); it.hasNext(); ) {
                if (valueMatches(pieces, it.next())) {
                    return true;
                }
            }
            return false;
        }

        private static boolean valueMatches(List<String> pieces, String v) {
            String value = v.toLowerCase(Locale.ENGLISH);
            if (pieces.size() == 1) {
                // equality
                return value.equals(
                    pieces.get(0).toLowerCase(Locale.ENGLISH));
            }
            // presence or substring
            String initial = pieces.get(0).toLowerCase(Locale.ENGLISH);
            String last = pieces.get(pieces.size() - 1)
                .toLowerCase(Locale.ENGLISH);
            if (!value.startsWith(initial)) {
                return false;
            }
            int index = initial.length();
            for (int i = 1; i < pieces.size() - 1; i++) {
                String any = pieces.get(i).toLowerCase(Locale.ENGLISH);
                int found = value.indexOf(any, index);
                if (found < 0) {
                    return false;
                }
                index = found + any.length();
            }
            return value.length() - last.length() >= index &&
                value.endsWith(last);
        }

        private int hexDigit() throws InvalidSearchFilterException {
            int digit = Character.digit(peek(), 16);
            if (digit < 0) {
                throw error("invalid escape sequence");
            }
            pos++;
            return digit;
        }

        private char peek() throws InvalidSearchFilterException {
            if (pos >= filter.length()) {
                throw error("unbalanced parenthesis");
            }
            return filter.charAt(pos);
        }

        private void expect(char c) throws InvalidSearchFilterException {
            if (peek() != c) {
                throw error("expected '" + c + "'");
            }
            pos++;
        }

        private InvalidSearchFilterException error(String message) {
            return new InvalidSearchFilterException(
                message + " at position " + pos + " of " + filter);
        }
    }
}
