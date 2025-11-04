from django.urls import path
from monitor import views

urlpatterns = [
    path('dashboard/', views.dashboard, name='dashboard'),
    # Add other URLs as needed
]