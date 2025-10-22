import sys
packages = ['streamlit','plotly','streamlit_plotly_events']
for p in packages:
    try:
        __import__(p)
        print(p, 'OK')
    except Exception as e:
        print(p, 'ERROR', e)
        sys.exit(1)
print('All imports OK')
