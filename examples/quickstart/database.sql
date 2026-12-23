-- The server's own login. It may make its schema in the database, and read nothing else.
\set password `echo "$AUTH_DB_PASSWORD"`
create role signin login password :'password';
grant create on database app to signin;
